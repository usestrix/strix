"""Host-side Android tools for the standard Strix MCP connection lifecycle."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import signal
import threading
from collections import deque
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from mcp.server.fastmcp import FastMCP, Image

from strix.android.device import AndroidDevice, DeviceConfig


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable


MAX_TRANSFER_BYTES = 512 * 1024 * 1024
MAX_TEXT_CHARS = 32000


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

    def shared_path(self, relative: str) -> Path:
        path = Path(relative)
        if not relative or path.is_absolute() or ".." in path.parts:
            raise ValueError("Use a relative path inside the shared testing directory")
        resolved = (self.shared_dir / path).resolve()
        if not resolved.is_relative_to(self.shared_dir) or resolved == self.shared_dir:
            raise ValueError("Path escapes the shared testing directory")
        return resolved

    def status(self) -> dict[str, Any]:
        info = dict(self.device.start())
        info["shared_files"] = [
            str(p.relative_to(self.shared_dir))
            for p in self.shared_dir.glob("*.apk")
            if not p.is_symlink()
        ]
        info["state_directory"] = str(self.device.directory)
        return info

    def shell(self, command: str, timeout: int = 30) -> str:
        if not command.strip() or "\0" in command or not 1 <= timeout <= 120:
            raise ValueError("Provide an Android shell command and timeout between 1 and 120s")
        output = self.device.adb("shell", command, timeout=timeout)
        return self.save_text("shell", output)

    def save_text(self, name: str, output: bytes) -> str:
        path = self.device.directory / f"{name}-{uuid4().hex}.txt"
        path.write_bytes(output)
        text = output.decode(errors="replace")
        if len(text) > MAX_TEXT_CHARS:
            text = text[:MAX_TEXT_CHARS] + "\n[output truncated; full output saved]"
        return f"Evidence: {path}\n{text}"

    def install(self, relative_apk: str) -> dict[str, str]:
        source = self.shared_path(relative_apk)
        if source.suffix.lower() != ".apk" or not source.is_file():
            raise ValueError("Installation requires an APK inside shared-dir")
        if source.stat().st_size > MAX_TRANSFER_BYTES:
            raise ValueError("APK exceeds 512 MiB limit")
        self.device.start()
        # Snapshot before install so a concurrent sandbox write cannot change recorded evidence.
        with source.open("rb") as stream:
            data = stream.read(MAX_TRANSFER_BYTES + 1)
        if len(data) > MAX_TRANSFER_BYTES:
            raise ValueError("APK exceeds 512 MiB limit")
        snapshot = self.device.directory / f"install-{uuid4().hex}.apk"
        snapshot.write_bytes(data)
        output = self.device.adb("install", "-r", str(snapshot), timeout=120)
        result = output.decode(errors="replace")
        if "Success" not in result.splitlines():
            raise ValueError(f"Android installation did not succeed: {result}")
        return {
            "result": result,
            "sha256": hashlib.sha256(data).hexdigest(),
            "snapshot": str(snapshot),
        }

    def screenshot(self) -> Image:
        data = self.device.adb("exec-out", "screencap", "-p")
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("Device did not return a PNG screenshot")
        (self.device.directory / f"screenshot-{uuid4().hex}.png").write_bytes(data)
        return Image(data=data, format="png")

    def ui(self) -> str:
        self.device.adb("shell", "uiautomator dump /data/local/tmp/strix-ui.xml", timeout=30)
        return self.save_text(
            "ui", self.device.adb("exec-out", "cat", "/data/local/tmp/strix-ui.xml")
        )

    def logs(self) -> str:
        return self.save_text("logcat", self.device.adb("logcat", "-d", "-t", "500"))

    def push(self, relative_file: str, device_path: str) -> str:
        source = self.shared_path(relative_file)
        if not source.is_file() or source.stat().st_size > MAX_TRANSFER_BYTES:
            raise ValueError("Source must be a file of at most 512 MiB inside shared-dir")
        self.validate_device_path(device_path)
        return self.device.adb("push", str(source), device_path, timeout=120).decode(
            errors="replace"
        )

    @staticmethod
    def validate_device_path(path: str) -> None:
        if not path.startswith("/") or any(ord(char) < 32 for char in path):
            raise ValueError("Use an absolute Android filesystem path without control characters")

    def capture_start(self) -> dict[str, str]:
        self.device.start()
        if self.collector is not None:
            # ADB restarts remove reverse mappings while the HTTP server stays alive.
            port = f"tcp:{self.collector.server_port}"
            self.device.adb("reverse", port, port)
            return {"device_url": f"http://127.0.0.1:{self.collector.server_port}/"}
        tools = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.capture()

            def do_POST(self) -> None:
                self.capture()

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

            def log_message(self, _format: str, *_args: object) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        try:
            self.device.adb("reverse", f"tcp:{server.server_port}", f"tcp:{server.server_port}")
        except BaseException:
            server.server_close()
            raise
        self.collector = server
        self.collector_thread = threading.Thread(target=server.serve_forever, daemon=True)
        self.collector_thread.start()
        return {"device_url": f"http://127.0.0.1:{server.server_port}/"}

    def capture_requests(self) -> list[dict[str, Any]]:
        with self.request_lock:
            return list(self.requests)

    def close(self) -> None:
        try:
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

    async def execute(function: Callable[..., Any], *args: Any) -> Any:
        # All agents share one device. Serialize actions, and finish a cancelled action
        # before permitting cleanup to destroy the device underneath the worker thread.
        async with lock:
            task = asyncio.create_task(asyncio.to_thread(function, *args))
            try:
                return await asyncio.shield(task)
            except asyncio.CancelledError:
                await task
                raise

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

    @server.tool()
    async def android_status() -> dict[str, Any]:
        """Boot the dedicated device if needed; report SDK, ABI, fingerprint and available APKs.

        Load the `android_dynamic` skill before testing an app on this device.
        """
        return await execute(tools.status)  # type: ignore[no-any-return]

    @server.tool()
    async def android_shell(command: str, timeout: int = 30) -> str:
        """Run an Android shell command, e.g. am start, input tap/text, pm clear, or getprop.

        The command cannot run on the host. Keep testing within the supplied APK scope.
        """
        return await execute(tools.shell, command, timeout)  # type: ignore[no-any-return]

    @server.tool()
    async def android_install(relative_apk: str) -> dict[str, str]:
        """Install a target or built attacker APK from a path relative to the shared target dir.

        Build attacker apps in the Linux sandbox, then copy the APK into that directory.
        """
        return await execute(tools.install, relative_apk)  # type: ignore[no-any-return]

    @server.tool()
    async def android_screenshot() -> Image:
        """Return a screenshot of the Android device and retain the PNG as evidence."""
        return await execute(tools.screenshot)  # type: ignore[no-any-return]

    @server.tool()
    async def android_ui() -> str:
        """Read the current Android UI hierarchy to locate controls and text for interaction."""
        return await execute(tools.ui)  # type: ignore[no-any-return]

    @server.tool()
    async def android_logs() -> str:
        """Read the last 500 logcat lines; full output is retained as evidence."""
        return await execute(tools.logs)  # type: ignore[no-any-return]

    @server.tool()
    async def android_push(relative_file: str, device_path: str) -> str:
        """Copy a file from the shared testing directory to an absolute path on Android."""
        return await execute(tools.push, relative_file, device_path)  # type: ignore[no-any-return]

    @server.tool()
    async def android_capture_start() -> dict[str, str]:
        """Start a controlled local HTTP receiver; returns its device-accessible URL.

        Use this to observe requests/headers without contacting third-party hosts.
        """
        return await execute(tools.capture_start)  # type: ignore[no-any-return]

    @server.tool()
    async def android_capture_requests() -> list[dict[str, Any]]:
        """Read the most recent 100 requests observed by the controlled HTTP receiver."""
        return await execute(tools.capture_requests)  # type: ignore[no-any-return]

    return server


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--shared-dir", type=Path, required=True)
    args = parser.parse_args()
    config = DeviceConfig.model_validate_json(args.config.read_text())
    tools = DeviceTools(AndroidDevice(config), args.shared_dir)
    # stdio clients often terminate their subprocess with SIGTERM. Convert it to
    # asyncio's handled interrupt so the server's lifespan can clean up the device.
    signal.signal(signal.SIGTERM, lambda _signum, _frame: signal.raise_signal(signal.SIGINT))
    create_server(tools).run(transport="stdio")


if __name__ == "__main__":
    main()
