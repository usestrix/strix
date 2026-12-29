"""Frida runtime instrumentation over loopback-only ADB port forwarding."""

from __future__ import annotations

import contextlib
import importlib
import json
import re
import shlex
import socket
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import uuid4


if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from strix.android.device import AndroidDevice


DEVICE_FRIDA_PATH = "/data/local/tmp/strix-frida-server"
FALLBACK_DEVICE_PATHS = (
    DEVICE_FRIDA_PATH,
    "/data/local/tmp/frida-server",
    "/system/bin/frida-server",
)
DEVICE_FRIDA_PORT = 27042
DEVICE_FRIDA_PORT_HEX = f"{DEVICE_FRIDA_PORT:04X}"
DEVICE_FRIDA_LOG = "/data/local/tmp/strix-frida.log"
MAX_FRIDA_MESSAGES = 500
MAX_FRIDA_SESSIONS = 8
MAX_SCRIPT_BYTES = 1024 * 1024
MAX_DATA_HEX_BYTES = 4096
STARTUP_TIMEOUT_S = 10.0

ABI_TO_FRIDA_ARCH: dict[str, str] = {
    "arm64-v8a": "android-arm64",
    "armeabi-v7a": "android-arm",
    "x86_64": "android-x86_64",
    "x86": "android-x86",
}
_COMPRESSED_SUFFIXES = frozenset({".xz", ".gz", ".bz2", ".zip", ".tar", ".tgz"})


def _load_frida() -> Any:
    """Import the optional host-side ``frida`` package lazily."""
    try:
        return importlib.import_module("frida")
    except ImportError as error:
        raise ValueError(
            "Install the Python 'frida' package on the host "
            "(for example: uv pip install frida) to use Frida tools"
        ) from error


def _allocate_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _expected_arches(abis: Sequence[str]) -> list[str]:
    arches: list[str] = []
    for abi in abis:
        arch = ABI_TO_FRIDA_ARCH.get(abi.strip())
        if arch and arch not in arches:
            arches.append(arch)
    return arches


def resolve_frida_server(configured: Path | None, abis: Sequence[str]) -> Path | None:
    """Resolve an operator-configured frida-server file or ABI-indexed directory."""
    if configured is None:
        return None
    path = configured.expanduser().resolve()
    if path.is_file():
        if path.suffix.lower() in _COMPRESSED_SUFFIXES:
            raise ValueError(
                f"Configured frida_server {path} is compressed; decompress the binary first"
            )
        return path
    if path.is_dir():
        arches = _expected_arches(abis)
        files = sorted(
            (candidate for candidate in path.iterdir() if candidate.is_file()),
            key=lambda item: item.name,
            reverse=True,
        )
        for arch in arches:
            token = re.compile(rf"(?:^|-){re.escape(arch)}(?:$|-|\.)")
            for candidate in files:
                lowered = candidate.name.lower()
                if (
                    "frida-server" in lowered
                    and token.search(lowered)
                    and candidate.suffix.lower() not in _COMPRESSED_SUFFIXES
                ):
                    return candidate
        expected = ", ".join(arches) or ", ".join(abis) or "unknown"
        raise ValueError(
            f"No decompressed frida-server binary in {path} matches device ABI(s) ({expected})"
        )
    raise ValueError(f"Configured frida_server path does not exist: {path}")


@dataclass
class FridaSession:
    """One live Frida script attachment and its bounded message log."""

    session_id: str
    target: str
    mode: str
    pid: int | None
    session: Any
    script: Any
    log_path: Path
    messages: deque[dict[str, Any]] = field(
        default_factory=lambda: deque(maxlen=MAX_FRIDA_MESSAGES)
    )
    lock: threading.Lock = field(default_factory=threading.Lock)
    detached: bool = False
    detach_reason: str | None = None
    total_messages: int = 0

    def record_message(self, message: dict[str, Any], data: bytes | None = None) -> None:
        record: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "type": str(message.get("type", "unknown")),
        }
        if "payload" in message:
            record["payload"] = message["payload"]
        if "description" in message:
            record["description"] = message["description"]
        if "stack" in message:
            record["stack"] = message["stack"]
        if "fileName" in message:
            record["file"] = message["fileName"]
        if "lineNumber" in message:
            record["line"] = message["lineNumber"]
        if data:
            record["data_len"] = len(data)
            record["data_hex"] = data[:MAX_DATA_HEX_BYTES].hex()
            if len(data) > MAX_DATA_HEX_BYTES:
                record["data_truncated"] = True
        with self.lock:
            self.total_messages += 1
            self.messages.append(record)
            with contextlib.suppress(OSError), self.log_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(record, default=str) + "\n")

    def mark_detached(self, reason: str, *_extra: Any) -> None:
        with self.lock:
            self.detached = True
            self.detach_reason = str(reason)

    def snapshot(self, *, clear: bool = False) -> dict[str, Any]:
        with self.lock:
            items = list(self.messages)
            if clear:
                self.messages.clear()
            return {
                "session_id": self.session_id,
                "target": self.target,
                "mode": self.mode,
                "pid": self.pid,
                "active": not self.detached,
                "detach_reason": self.detach_reason,
                "total_messages": self.total_messages,
                "evidence_path": str(self.log_path),
                "messages": items,
            }

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.script.unload()
        with contextlib.suppress(Exception):
            self.session.detach()
        with self.lock:
            self.detached = True


class FridaManager:
    """Manage frida-server on one Android device and live host-side sessions."""

    def __init__(self, device: AndroidDevice) -> None:
        self.device = device
        self._local_port: int | None = None
        self._manager: Any = None
        self._remote: Any = None
        self._remote_address: str | None = None
        self._sessions: dict[str, FridaSession] = {}

    def _server_listening(self) -> bool:
        output = self.device.adb(
            "shell",
            (
                f"grep -qi ':{DEVICE_FRIDA_PORT_HEX} ' "
                "/proc/net/tcp /proc/net/tcp6 2>/dev/null && echo listening || true"
            ),
            timeout=15,
        )
        return "listening" in output.decode(errors="replace")

    def _find_device_binary(self) -> str | None:
        checks = " || ".join(
            f"(test -f {shlex.quote(path)} && echo {shlex.quote(path)})"
            for path in FALLBACK_DEVICE_PATHS
        )
        output = self.device.adb("shell", f"{checks} || true", timeout=15)
        found = output.decode(errors="replace").strip().splitlines()
        return found[0].strip() if found and found[0].strip() else None

    def _launch_device_server(self, device_path: str) -> None:
        quoted = shlex.quote(device_path)
        log = shlex.quote(DEVICE_FRIDA_LOG)
        chmod = f"chmod 0755 {quoted} && " if device_path.startswith("/data/local/tmp/") else ""
        # -D daemonizes frida-server cleanly so `adb shell` returns immediately without hanging
        # on inherited stdio descriptors.
        launch = f"{chmod}{quoted} -D -l 127.0.0.1:{DEVICE_FRIDA_PORT} >{log} 2>&1 </dev/null"
        self.device.adb("shell", launch, timeout=15)

    def _ensure_device_server(self, frida_version: str) -> None:
        if self._server_listening():
            return
        abis = self.device.metadata.get("abis") or []
        local_bin = resolve_frida_server(self.device.config.frida_server, abis)
        if local_bin is not None:
            self.device.adb("push", str(local_bin), DEVICE_FRIDA_PATH, timeout=120)
            self._launch_device_server(DEVICE_FRIDA_PATH)
            return
        device_bin = self._find_device_binary()
        if device_bin is not None:
            self._launch_device_server(device_bin)
            return
        arches = ", ".join(_expected_arches(abis)) or ", ".join(abis) or "unknown"
        version_hint = f" (matching host frida {frida_version})" if frida_version else ""
        raise ValueError(
            f"frida-server is not running or installed on the device. "
            f"Provide a decompressed frida-server binary for {arches}{version_hint} via "
            "--frida-server in strix.android.configure "
            "(or push it to /data/local/tmp/frida-server)."
        )

    def _server_log_excerpt(self) -> str:
        with contextlib.suppress(OSError, ValueError, subprocess.TimeoutExpired):
            cmd = f"tail -n 20 {shlex.quote(DEVICE_FRIDA_LOG)} 2>&1 || true"
            raw = self.device.adb("shell", cmd)
            text = raw.decode(errors="replace").strip()
            if text:
                return f" (frida-server log: {text[-400:]})"
        return ""

    def _ensure_remote(self) -> Any:
        frida = _load_frida()
        self.device.start()
        version = str(getattr(frida, "__version__", ""))
        self._ensure_device_server(version)
        if self._local_port is None:
            self._local_port = _allocate_loopback_port()
        # Repeat forward on every setup: ADB restarts clear existing port forwards.
        self.device.adb("forward", f"tcp:{self._local_port}", f"tcp:{DEVICE_FRIDA_PORT}")
        address = f"127.0.0.1:{self._local_port}"
        if self._remote is None or self._remote_address != address:
            self._manager = frida.get_device_manager()
            self._remote = self._manager.add_remote_device(address)
            self._remote_address = address
        deadline = time.monotonic() + STARTUP_TIMEOUT_S
        last_error = "frida-server did not respond"
        while time.monotonic() < deadline:
            try:
                self._remote.enumerate_processes()
            except Exception as error:  # noqa: BLE001 -- frida raises custom C-extension errors
                last_error = str(error)
                time.sleep(0.25)
            else:
                return self._remote
        raise ValueError(
            f"Timed out connecting to frida-server at {address}: {last_error}"
            f"{self._server_log_excerpt()}"
        )

    def ps(self) -> list[dict[str, Any]]:
        """List running Android processes visible to Frida."""
        remote = self._ensure_remote()
        processes = remote.enumerate_processes()
        rows: list[dict[str, Any]] = []
        for proc in processes:
            entry: dict[str, Any] = {"pid": int(proc.pid), "name": str(proc.name)}
            identifier = getattr(proc, "identifier", None)
            if identifier:
                entry["identifier"] = str(identifier)
            rows.append(entry)
        rows.sort(key=lambda item: int(item["pid"]))
        return rows

    def start(
        self,
        target: str,
        script_source: str,
        *,
        mode: str = "attach",
        wait_seconds: float = 1.0,
    ) -> dict[str, Any]:
        """Attach to or spawn an Android target with a Frida JS script."""
        cleaned_target = target.strip()
        if not cleaned_target or any(ord(ch) < 32 for ch in cleaned_target):
            raise ValueError("Provide a valid Android package name, process name, or PID")
        if mode not in {"attach", "spawn"}:
            raise ValueError("mode must be 'attach' or 'spawn'")
        if not script_source.strip():
            raise ValueError("Provide non-empty Frida JavaScript source")
        if len(script_source.encode("utf-8")) > MAX_SCRIPT_BYTES:
            raise ValueError("Frida script exceeds 1 MiB limit")
        if not 0 <= wait_seconds <= 30:
            raise ValueError("wait_seconds must be between 0 and 30")
        if len(self._sessions) >= MAX_FRIDA_SESSIONS:
            raise ValueError(
                f"At most {MAX_FRIDA_SESSIONS} concurrent Frida sessions are allowed; "
                "stop an existing session with android_frida_stop first"
            )

        remote = self._ensure_remote()
        pid: int | None = None
        if mode == "spawn":
            pid = int(remote.spawn([cleaned_target]))
            session = remote.attach(pid)
        else:
            attach_target: int | str = (
                int(cleaned_target) if cleaned_target.isdigit() else cleaned_target
            )
            session = remote.attach(attach_target)
            raw_pid = getattr(session, "pid", None)
            pid = (
                int(raw_pid)
                if raw_pid is not None
                else (int(cleaned_target) if cleaned_target.isdigit() else None)
            )

        session_id = "frida-" + uuid4().hex[:12]
        log_path = self.device.directory / f"{session_id}.jsonl"
        script = session.create_script(script_source)
        managed = FridaSession(
            session_id=session_id,
            target=cleaned_target,
            mode=mode,
            pid=pid,
            session=session,
            script=script,
            log_path=log_path,
        )
        script.on("message", managed.record_message)
        session.on("detached", managed.mark_detached)
        try:
            script.load()
            if mode == "spawn" and pid is not None:
                remote.resume(pid)
        except BaseException:
            managed.close()
            raise

        self._sessions[session_id] = managed
        if wait_seconds > 0:
            time.sleep(wait_seconds)
        return managed.snapshot(clear=False)

    def messages(self, session_id: str | None = None, *, clear: bool = False) -> dict[str, Any]:
        """Read captured messages from one or all active Frida sessions."""
        if session_id is not None:
            managed = self._sessions.get(session_id)
            if managed is None:
                raise ValueError(f"Unknown Frida session {session_id!r}")
            return managed.snapshot(clear=clear)
        return {
            "sessions": [managed.snapshot(clear=clear) for managed in self._sessions.values()],
        }

    def stop(self, session_id: str | None = None) -> dict[str, Any]:
        """Unload script(s) and detach one or all Frida sessions."""
        if session_id is not None:
            managed = self._sessions.pop(session_id, None)
            if managed is None:
                raise ValueError(f"Unknown Frida session {session_id!r}")
            managed.close()
            return {"stopped": [session_id]}
        stopped = list(self._sessions)
        for sid in stopped:
            self._sessions.pop(sid).close()
        return {"stopped": stopped}

    def close(self) -> None:
        """Detach every session and clean up host-side Frida port forwards."""
        self.stop()
        if self._manager is not None and self._remote_address is not None:
            with contextlib.suppress(Exception):
                self._manager.remove_remote_device(self._remote_address)
        self._remote = None
        self._remote_address = None
        if self._local_port is not None:
            port = self._local_port
            self._local_port = None
            with contextlib.suppress(OSError, ValueError, subprocess.TimeoutExpired):
                self.device.adb("forward", "--remove", f"tcp:{port}", timeout=10)
