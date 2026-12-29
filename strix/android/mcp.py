"""Host-side Android tools for the standard Strix MCP connection lifecycle."""

from __future__ import annotations

import argparse
import asyncio
import functools
import hashlib
import json
import os
import shlex
import signal
import threading
from collections import deque
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from mcp.server.fastmcp import FastMCP, Image

from strix.android import emulator
from strix.android.device import AndroidDevice, DeviceConfig
from strix.android.frida import MAX_SCRIPT_BYTES, FridaManager
from strix.android.proxy import ProxyManager, validate_upstream_proxy


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable


ENV_STATE_DIR = "STRIX_ANDROID_STATE_DIR"
ENV_UPSTREAM_PROXY = "STRIX_ANDROID_UPSTREAM_PROXY"
MAX_TRANSFER_BYTES = 512 * 1024 * 1024
MAX_TEXT_CHARS = 32000
TOOL_METHODS = (
    "status",
    "shell",
    "emu",
    "install",
    "screenshot",
    "ui",
    "logs",
    "push",
    "capture_start",
    "capture_requests",
    "proxy_start",
    "proxy_stop",
    "proxy_requests",
    "proxy_view",
    "frida_ps",
    "frida_start",
    "frida_messages",
    "frida_stop",
)


class DeviceTools:
    """Filesystem access is restricted to the operator's shared testing directory."""

    def __init__(self, device: AndroidDevice, shared_dir: Path) -> None:
        self.device = device
        self.shared_dir = shared_dir.expanduser().resolve(strict=True)
        if not self.shared_dir.is_dir():
            raise ValueError("shared-dir must be the scan's dedicated local target directory")
        self.collector: ThreadingHTTPServer | None = None
        self.collector_thread: threading.Thread | None = None
        self.requests: deque[dict[str, Any]] = deque(maxlen=100)
        self.request_lock = threading.Lock()
        self.proxy = ProxyManager(device)
        self.frida = FridaManager(device)

    def shared_path(self, relative: str) -> Path:
        path = Path(relative)
        if not relative or path.is_absolute() or ".." in path.parts:
            raise ValueError("Use a relative path inside the shared testing directory")
        resolved = (self.shared_dir / path).resolve()
        if not resolved.is_relative_to(self.shared_dir) or resolved == self.shared_dir:
            raise ValueError("Path escapes the shared testing directory")
        return resolved

    def status(self) -> dict[str, Any]:
        """Boot the dedicated device if needed; report SDK, ABI, fingerprint and available APKs.

        Load the `android_dynamic` skill before testing an app on this device.
        """
        info = dict(self.device.start())
        info["shared_files"] = [
            str(p.relative_to(self.shared_dir))
            for p in self.shared_dir.glob("*.apk")
            if not p.is_symlink()
        ]
        info["state_directory"] = str(self.device.directory)
        return info

    def shell(self, command: str, timeout: int = 30) -> str:
        """Run an Android shell command, e.g. am start, input tap/text, pm clear, or getprop.

        The command cannot run on the host. Keep testing within the supplied APK scope.
        """
        if not command.strip() or "\0" in command or not 1 <= timeout <= 120:
            raise ValueError("Provide an Android shell command and timeout between 1 and 120s")
        output = self.device.adb("shell", command, timeout=timeout)
        return self.save_text("shell", output)

    def emu(self, command: str) -> str:
        """Run an Android Emulator console command (geo, sms, finger, sensor, power, network).

        Example: ``finger touch 1``, ``geo fix -122.084 37.422``, or ``sms send 5551234 123456``.
        """
        if not command.strip() or "\0" in command or any(ord(ch) < 32 for ch in command):
            raise ValueError("Provide a valid Android Emulator console command")
        parts = shlex.split(command)
        if not parts or parts[0].lower() not in emulator.EMU_ALLOWED_COMMANDS:
            allowed = ", ".join(sorted(emulator.EMU_ALLOWED_COMMANDS))
            raise ValueError(f"Unsupported emulator console command; allowed: {allowed}")
        output = self.device.adb("emu", *parts, timeout=30)
        return self.save_text("emu", output)

    def save_text(self, name: str, output: bytes) -> str:
        path = self.device.directory / f"{name}-{uuid4().hex}.txt"
        path.write_bytes(output)
        text = output.decode(errors="replace")
        if len(text) > MAX_TEXT_CHARS:
            text = text[:MAX_TEXT_CHARS] + "\n[output truncated; full output saved]"
        return f"Evidence: {path}\n{text}"

    def _snapshot_apk(self, source: Path, label: str) -> tuple[Path, str]:
        with source.open("rb") as stream:
            data = stream.read(MAX_TRANSFER_BYTES + 1)
        if len(data) > MAX_TRANSFER_BYTES:
            raise ValueError("APK exceeds 512 MiB limit")
        snapshot = self.device.directory / f"install-{label}-{uuid4().hex}.apk"
        snapshot.write_bytes(data)
        return snapshot, hashlib.sha256(data).hexdigest()

    def install(self, relative_apk: str) -> dict[str, Any]:
        """Install a target or built attacker APK (or directory of split APKs) from shared-dir.

        Build attacker apps in the Linux sandbox, then copy the APK into that directory.
        Pass a relative directory containing split APKs to install via ``adb install-multiple``.
        """
        source = self.shared_path(relative_apk)
        self.device.start()
        flags = emulator.install_flags(str(self.device.metadata.get("sdk", "")))
        if source.is_dir():
            apks = sorted(p for p in source.glob("*.apk") if p.is_file() and not p.is_symlink())
            if not apks:
                raise ValueError("Split APK directory contains no .apk files")
            snapshots: list[tuple[Path, str]] = [
                self._snapshot_apk(apk, f"split-{idx}") for idx, apk in enumerate(apks)
            ]
            output = self.device.adb(
                "install-multiple", *flags, *(str(snap) for snap, _ in snapshots), timeout=180
            )
            result = output.decode(errors="replace")
            if "Success" not in result.splitlines():
                raise ValueError(f"Android installation did not succeed: {result}")
            return {
                "result": result,
                "sha256s": {
                    apk.name: digest for apk, (_, digest) in zip(apks, snapshots, strict=True)
                },
                "snapshots": [str(snap) for snap, _ in snapshots],
            }
        if source.suffix.lower() != ".apk" or not source.is_file():
            raise ValueError("Installation requires an APK file or split-APK dir inside shared-dir")
        # Snapshot before install so a concurrent sandbox write cannot change recorded evidence.
        snapshot, digest = self._snapshot_apk(source, "single")
        output = self.device.adb("install", *flags, str(snapshot), timeout=120)
        result = output.decode(errors="replace")
        if "Success" not in result.splitlines():
            raise ValueError(f"Android installation did not succeed: {result}")
        return {
            "result": result,
            "sha256": digest,
            "snapshot": str(snapshot),
        }

    def screenshot(self) -> Image:
        """Return a screenshot of the Android device and retain the PNG as evidence."""
        data = self.device.adb("exec-out", "screencap", "-p")
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("Device did not return a PNG screenshot")
        (self.device.directory / f"screenshot-{uuid4().hex}.png").write_bytes(data)
        return Image(data=data, format="png")

    def ui(self) -> str:
        """Read the current Android UI hierarchy to locate controls and text for interaction."""
        self.device.adb("shell", "uiautomator dump /data/local/tmp/strix-ui.xml", timeout=30)
        return self.save_text(
            "ui", self.device.adb("exec-out", "cat", "/data/local/tmp/strix-ui.xml")
        )

    def logs(self) -> str:
        """Read the last 500 logcat lines; full output is retained as evidence."""
        return self.save_text("logcat", self.device.adb("logcat", "-d", "-t", "500"))

    def push(self, relative_file: str, device_path: str) -> str:
        """Copy a file from the shared testing directory to an absolute path on Android."""
        source = self.shared_path(relative_file)
        if not source.is_file() or source.stat().st_size > MAX_TRANSFER_BYTES:
            raise ValueError("Source must be a file of at most 512 MiB inside shared-dir")
        if not device_path.startswith("/") or any(ord(char) < 32 for char in device_path):
            raise ValueError("Use an absolute Android filesystem path without control characters")
        return self.device.adb("push", str(source), device_path, timeout=120).decode(
            errors="replace"
        )

    def capture_start(self) -> dict[str, str]:
        """Start a controlled local HTTP receiver; returns its device-accessible URL.

        Use this to observe requests/headers without contacting third-party hosts.
        """
        self.device.start()
        if self.collector is None:
            self.collector = ThreadingHTTPServer(("127.0.0.1", 0), self._capture_handler())
            self.collector_thread = threading.Thread(
                target=self.collector.serve_forever, daemon=True
            )
            self.collector_thread.start()
        # Repeated on every call: ADB restarts remove reverse mappings while the
        # HTTP server stays alive.
        port = self.collector.server_port
        self.device.adb("reverse", f"tcp:{port}", f"tcp:{port}")
        return {"device_url": f"http://127.0.0.1:{port}/"}

    def _capture_handler(self) -> type[BaseHTTPRequestHandler]:
        tools = self

        class Handler(BaseHTTPRequestHandler):
            def capture(self) -> None:
                self.connection.settimeout(5)
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self.send_error(400)
                    return
                if size < 0 or size > 65536 or self.headers.get("Transfer-Encoding"):
                    self.send_error(413)
                    return
                body = self.rfile.read(size).decode(errors="replace")
                record = {
                    "method": self.command,
                    "path": self.path,
                    "headers": list(self.headers.items()),
                    "body": body,
                }
                with tools.request_lock:
                    tools.requests.append(record)
                    with (tools.device.directory / "http-requests.jsonl").open("a") as stream:
                        stream.write(json.dumps(record) + "\n")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"Strix controlled test endpoint\n")

            do_GET = do_POST = capture  # noqa: N815

            def log_message(self, _format: str, *_args: object) -> None:
                pass

        return Handler

    def capture_requests(self) -> list[dict[str, Any]]:
        """Read the most recent 100 requests observed by the controlled HTTP receiver."""
        with self.request_lock:
            return list(self.requests)

    def proxy_start(
        self,
        install_ca: bool = True,
        mitm: bool = True,
        passthrough_hosts: list[str] | None = None,
    ) -> dict[str, Any]:
        """Start the loopback HTTP/HTTPS capture proxy and configure Android to route through it.

        Installs a disposable per-scan Root CA into Android's system and APEX Conscrypt trust
        stores (when install_ca is True) so app HTTPS traffic is decrypted and logged without
        repackaging the APK. Apps with custom certificate pinning may still require Frida hooks
        or passthrough_hosts entries.
        """
        return self.proxy.start(
            install_ca=install_ca, mitm=mitm, passthrough_hosts=passthrough_hosts
        )

    def proxy_stop(self) -> dict[str, Any]:
        """Stop the HTTP/HTTPS capture proxy and clear Android's global http_proxy setting."""
        return self.proxy.stop()

    def proxy_requests(
        self,
        host: str | None = None,
        path: str | None = None,
        method: str | None = None,
        status: int | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List captured HTTP/HTTPS exchanges from the Android capture proxy, newest first."""
        return self.proxy.requests(host=host, path=path, method=method, status=status, limit=limit)

    def proxy_view(self, request_id: str) -> dict[str, Any]:
        """Inspect full headers and decoded bodies for one captured proxy exchange by id."""
        record = self.proxy.view(request_id)
        for field in ("request_body", "response_body"):
            body = str(record.get(field, ""))
            if len(body) > MAX_TEXT_CHARS:
                record[field] = body[:MAX_TEXT_CHARS] + "\n[body truncated; full record saved]"
                record[f"{field}_truncated"] = True
        return record

    def frida_ps(self) -> list[dict[str, Any]]:
        """List Android processes via Frida over loopback ADB port forwarding."""
        return self.frida.ps()

    def frida_start(
        self,
        target: str,
        script: str | None = None,
        script_path: str | None = None,
        mode: str = "attach",
        wait_seconds: float = 1.0,
    ) -> dict[str, Any]:
        """Inject a Frida JavaScript script into an Android app (spawn or attach).

        Pass inline JavaScript via `script` or a file relative to the shared target directory via
        `script_path`. The session stays active in the background while you drive the app; read
        events with `android_frida_messages` and detach with `android_frida_stop`.
        """
        if bool(script) == bool(script_path):
            raise ValueError("Provide exactly one of 'script' (inline JS) or 'script_path'")
        if script_path is not None:
            source_file = self.shared_path(script_path)
            if not source_file.is_file():
                raise ValueError("script_path must point to a file inside shared-dir")
            raw = source_file.read_bytes()
            if len(raw) > MAX_SCRIPT_BYTES:
                raise ValueError("Frida script exceeds 1 MiB limit")
            script_source = raw.decode("utf-8", errors="replace")
        else:
            script_source = str(script or "")
        return self.frida.start(target, script_source, mode=mode, wait_seconds=wait_seconds)

    def frida_messages(self, session_id: str | None = None, clear: bool = False) -> dict[str, Any]:
        """Read messages, errors, and status captured from one or all active Frida sessions."""
        return self.frida.messages(session_id=session_id, clear=clear)

    def frida_stop(self, session_id: str | None = None) -> dict[str, Any]:
        """Unload script(s) and detach one Frida session (or all sessions if omitted)."""
        return self.frida.stop(session_id=session_id)

    def close(self) -> None:
        try:
            try:
                self.frida.close()
            finally:
                try:
                    self.proxy.close()
                finally:
                    if self.collector is not None:
                        self.collector.shutdown()
                        self.collector.server_close()
                        if self.collector_thread is not None:
                            self.collector_thread.join(timeout=10)
                        self.collector = None
        finally:
            self.device.close()


def create_server(tools: DeviceTools) -> FastMCP:
    lock = asyncio.Lock()

    @asynccontextmanager
    async def lifespan(_server: FastMCP) -> AsyncIterator[None]:
        try:
            yield None
        finally:
            async with lock:
                await asyncio.to_thread(tools.close)

    server = FastMCP(
        "strix-android",
        lifespan=lifespan,
        instructions=(
            "Use this scan-owned Android device to test and revise hypotheses. "
            "Install APKs from the shared target directory; commands execute only on Android. "
            "Respect challenge restrictions; root access does not prove an allowed exploit. "
            "Use the controlled capture endpoint, not third-party servers."
        ),
    )

    def register(name: str, function: Callable[..., Any]) -> None:
        # The tool's schema and description come from the wrapped DeviceTools method.
        @functools.wraps(function)
        async def tool(*args: Any, **kwargs: Any) -> Any:
            # All agents share one device. Serialize actions, and finish a cancelled action
            # before permitting cleanup to destroy the device underneath the worker thread.
            async with lock:
                task = asyncio.create_task(asyncio.to_thread(function, *args, **kwargs))
                try:
                    return await asyncio.shield(task)
                except asyncio.CancelledError:
                    await task
                    raise

        tool.__name__ = f"android_{name}"
        server.add_tool(tool)

    for name in TOOL_METHODS:
        register(name, getattr(tools, name))
    return server


def _apply_runner_env_overrides(config: DeviceConfig, shared_dir: Path) -> DeviceConfig:
    """Apply runner-provided state-dir and upstream-proxy overrides when safe."""
    resolved_shared = shared_dir.expanduser().resolve(strict=True)
    updates: dict[str, Any] = {}
    if raw_state := os.environ.get(ENV_STATE_DIR, "").strip():
        candidate = Path(raw_state).expanduser().resolve()
        if not candidate.is_relative_to(resolved_shared):
            updates["state_dir"] = candidate
    if config.upstream_proxy is None and (
        raw_upstream := os.environ.get(ENV_UPSTREAM_PROXY, "").strip()
    ):
        updates["upstream_proxy"] = validate_upstream_proxy(raw_upstream)
    return config.model_copy(update=updates) if updates else config


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--shared-dir", type=Path, required=True)
    args = parser.parse_args()
    config = _apply_runner_env_overrides(
        DeviceConfig.model_validate_json(args.config.read_text()),
        args.shared_dir,
    )
    tools = DeviceTools(AndroidDevice(config), args.shared_dir)
    # stdio clients often terminate their subprocess with SIGTERM. Convert it to
    # asyncio's handled interrupt so the server's lifespan can clean up the device.
    signal.signal(signal.SIGTERM, lambda _signum, _frame: signal.raise_signal(signal.SIGINT))
    create_server(tools).run(transport="stdio")


if __name__ == "__main__":
    main()
