"""Persistent Android lifecycle and the normal Strix MCP integration."""

from __future__ import annotations

import asyncio
import hashlib
import json
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.request import Request, urlopen

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from strix.android import device, mcp
from strix.android.configure import write_config
from strix.android.device import AndroidDevice, DeviceConfig
from strix.tools.mcp.loader import load_user_mcp_configs


@pytest.fixture
def config(tmp_path: Path) -> DeviceConfig:
    host = tmp_path / "host"
    (host / "bin").mkdir(parents=True)
    for name in ("launch_cvd", "stop_cvd"):
        (host / "bin" / name).touch()
    images = tmp_path / "images"
    images.mkdir()
    qemu = tmp_path / "qemu"
    qemu.mkdir()
    (qemu / "qemu-system-aarch64").touch()
    return DeviceConfig(
        host_out=host,
        product_out=images,
        qemu_binary_dir=qemu,
        state_dir=tmp_path / "state",
        instance_num=91,
    )


@pytest.fixture
def commands(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    calls: list[list[str]] = []
    monkeypatch.setattr(device.shutil, "which", lambda _name: "/fake/adb")

    def run(args: list[str], _env: dict[str, str], _timeout: int = 30, **_kwargs: Any) -> str:
        calls.append(args)
        return ""

    monkeypatch.setattr(device, "command", run)

    def start_reaper(session: AndroidDevice) -> None:
        def wait(timeout: int) -> int:
            assert timeout == 130 and session._stop
            try:
                device.command(session._stop, session.env, 120)
                session.metadata.update(status="closed", cleanup="removed")
            except ValueError as error:
                session.metadata.update(cleanup="unconfirmed", cleanup_error=str(error))
            session._record()
            return 0

        monkeypatch.setattr(session, "_reaper", SimpleNamespace(wait=wait))

    monkeypatch.setattr(AndroidDevice, "_start_reaper", start_reaper)
    monkeypatch.setattr(
        device,
        "wait_for_boot",
        lambda *_a: {"fingerprint": "fixture", "abis": ["arm64-v8a"], "sdk": "36"},
    )
    return calls


def test_native_lifetime_is_owned_and_persistent(
    config: DeviceConfig, commands: list[list[str]]
) -> None:
    session = AndroidDevice(config)
    info = session.start()
    assert info["sdk"] == "36"
    assert "--instance_nums=91" in commands[0]
    assert "--resume=false" in commands[0]
    assert "--vm_manager=qemu_cli" in commands[0]
    assert "--vhost_user_vsock=true" in commands[0]
    assert "--device_external_network=slirp" in commands[0]
    assert "--enable_tap_devices=false" in commands[0]
    assert commands[1] == ["/fake/adb", "connect", "127.0.0.1:6610"]
    assert session.env["HOME"].startswith(str(session.directory))
    assert session.env["TMPDIR"] == str(session.directory / "tmp")
    assert Path(session.env["TMPDIR"]).is_dir()
    assert session.start() is info and len(commands) == 2
    session.close()
    assert commands[-1] == [str(config.host_out / "bin/stop_cvd"), "--instance_num=91"]
    assert json.loads((session.directory / "device.json").read_text())["cleanup"] == "removed"
    session.close()
    assert len(commands) == 3
    with pytest.raises(ValueError, match="fresh scan"):
        session.start()


def test_native_lock_rejects_concurrent_scans_without_stopping_first(
    config: DeviceConfig, commands: list[list[str]]
) -> None:
    first, second = AndroidDevice(config), AndroidDevice(config)
    first.start()
    try:
        with pytest.raises(ValueError, match="already in use"):
            second.start()
        assert len(commands) == 2
    finally:
        first.close()


def test_native_restart_accepts_closed_adb_connections(
    config: DeviceConfig, commands: list[list[str]]
) -> None:
    address = ("127.0.0.1", 6520 + config.instance_num - 1)
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(address)
        listener.listen()
        with socket.create_connection(address, timeout=2) as client:
            connection, _ = listener.accept()
            connection.close()
            assert client.recv(1) == b""

    session = AndroidDevice(config)
    try:
        assert session.start()["status"] == "ready"
    finally:
        session.close()
    assert commands


def test_native_rejects_live_adb_listener(config: DeviceConfig, commands: list[list[str]]) -> None:
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 6520 + config.instance_num - 1))
        listener.listen()
        session = AndroidDevice(config)
        with pytest.raises(OSError):
            session.start()
        assert not commands


def test_failed_boot_cleans_owned_device(
    config: DeviceConfig, commands: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_args: Any) -> None:
        raise ValueError("boot failed")

    monkeypatch.setattr(device, "wait_for_boot", fail)
    session = AndroidDevice(config)
    with pytest.raises(ValueError, match="boot failed"):
        session.start()
    assert "stop_cvd" in commands[-1][0]
    assert session.metadata["error"] == "boot failed"
    assert session._lock is None


def test_failed_cleanup_is_explicit(
    config: DeviceConfig, commands: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    session = AndroidDevice(config)
    session.start()

    def fail(*_args: Any, **_kwargs: Any) -> str:
        raise ValueError("stop failed")

    monkeypatch.setattr(device, "command", fail)
    with pytest.raises(ValueError, match="stop failed"):
        session.close()
    assert session.metadata["cleanup"] == "unconfirmed"
    assert session.metadata["cleanup_command"][-1] == "--instance_num=91"
    assert commands


def test_missing_tools_never_stops_a_device(
    config: DeviceConfig, commands: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(device.shutil, "which", lambda _name: None)
    session = AndroidDevice(config)
    with pytest.raises(ValueError, match="adb is missing"):
        session.start()
    assert not commands


@pytest.fixture
def tools(config: DeviceConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> mcp.DeviceTools:
    session = AndroidDevice(config)
    session.directory.mkdir(parents=True)
    session.serial = "127.0.0.1:6610"
    monkeypatch.setattr(session, "start", lambda: {"status": "ready", "sdk": "36"})
    shared = tmp_path / "shared"
    shared.mkdir()
    return mcp.DeviceTools(session, shared)


def test_install_is_snapshotted_and_only_reads_shared_files(
    tools: mcp.DeviceTools, monkeypatch: pytest.MonkeyPatch
) -> None:
    apk = tools.shared_dir / "input.apk"
    apk.write_bytes(b"fixture")
    calls = []
    monkeypatch.setattr(tools.device, "adb", lambda *a, **_k: calls.append(a) or b"Success\n")
    result = tools.install("input.apk")
    assert result["sha256"] == hashlib.sha256(b"fixture").hexdigest()
    assert Path(result["snapshot"]).read_bytes() == b"fixture"
    assert calls[0][:2] == ("install", "-r")
    with pytest.raises(ValueError, match="relative"):
        tools.install("../private.apk")
    (tools.shared_dir / "outside.apk").symlink_to(tools.shared_dir.parent / "private.apk")
    with pytest.raises(ValueError, match="escapes"):
        tools.install("outside.apk")


def test_adb_shell_is_serial_scoped_and_never_a_host_shell(
    config: DeviceConfig, commands: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    session = AndroidDevice(config)
    calls = []

    def run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, stdout=b"device output", stderr=b"")

    monkeypatch.setattr(device.subprocess, "run", run)
    try:
        assert session.adb("shell", "echo hi; id") == b"device output"
        assert calls[0][0] == ["/fake/adb", "-s", session.serial, "shell", "echo hi; id"]
        assert "shell" not in calls[0][1]
    finally:
        session.close()
    assert commands


@pytest.mark.parametrize(
    ("stdout", "stderr", "expected"),
    [
        (b"partial output", b"", "ADB exited 1: partial output"),
        (b"", b"", "ADB exited 1: no output"),
    ],
)
def test_adb_failure_includes_exit_code_and_available_output(
    config: DeviceConfig,
    commands: list[list[str]],
    monkeypatch: pytest.MonkeyPatch,
    stdout: bytes,
    stderr: bytes,
    expected: str,
) -> None:
    session = AndroidDevice(config)
    monkeypatch.setattr(
        device.subprocess,
        "run",
        lambda args, **_kwargs: subprocess.CompletedProcess(args, 1, stdout, stderr),
    )
    try:
        with pytest.raises(ValueError, match=expected):
            session.adb("shell", "test-command")
    finally:
        session.close()
    assert commands


def test_controlled_capture_and_reverse(
    tools: mcp.DeviceTools, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = []
    monkeypatch.setattr(tools.device, "adb", lambda *a, **_k: calls.append(a) or b"")
    try:
        url = tools.capture_start()["device_url"]
        assert tools.capture_start()["device_url"] == url
        req = Request(url + "capture", data=b"fixture", headers={"X-Test": "value"})  # noqa: S310
        with urlopen(req, timeout=5) as reply:  # noqa: S310 -- locally bound test server
            assert reply.status == 200
        assert calls[0][0] == "reverse"
        assert calls[0][1] == calls[0][2]
        assert calls == [calls[0], calls[0]]
        record = tools.capture_requests()[0]
        assert record["body"] == "fixture" and record["path"] == "/capture"
        assert ["X-Test", "value"] in json.loads(
            (tools.device.directory / "http-requests.jsonl").read_text()
        )["headers"]
    finally:
        tools.close()


async def test_mcp_tools_use_existing_discovery_and_image_contract(
    tools: mcp.DeviceTools, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tools.device, "adb", lambda *_a, **_k: b"\x89PNG\r\n\x1a\nfixture")
    server = mcp.create_server(tools)
    names = {tool.name for tool in await server.list_tools()}
    assert names == {
        "android_status",
        "android_install",
        "android_shell",
        "android_screenshot",
        "android_ui",
        "android_logs",
        "android_push",
        "android_capture_start",
        "android_capture_requests",
    }
    result = await server.call_tool("android_screenshot", {})
    assert result[0].type == "image"
    assert list(tools.device.directory.glob("screenshot-*.png"))


def test_generated_config_loads_through_standard_mcp_loader(
    config: DeviceConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("STRIX_MCP_ONLY", raising=False)
    monkeypatch.delenv("STRIX_MCP_EXCLUDE", raising=False)
    shared = tmp_path / "shared"
    shared.mkdir()
    path = write_config(config, shared, tmp_path / "connection")
    connections = load_user_mcp_configs(path)
    assert len(connections) == 1 and connections[0].transport == "stdio"
    assert connections[0].name == "android"
    assert connections[0].session_timeout_seconds == 900
    assert connections[0].max_concurrent_calls == 1
    with pytest.raises(FileExistsError):
        write_config(config, shared, tmp_path / "connection")
    with pytest.raises(ValueError, match="outside"):
        write_config(config, shared, shared / "connection")


async def test_mcp_actions_are_serialized(
    tools: mcp.DeviceTools, monkeypatch: pytest.MonkeyPatch
) -> None:
    active = 0
    peak = 0

    def status() -> dict[str, Any]:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        active -= 1
        return {"status": "ready"}

    monkeypatch.setattr(tools, "status", status)
    server = mcp.create_server(tools)
    await asyncio.gather(*(server.call_tool("android_status", {}) for _ in range(3)))
    assert peak == 1


async def test_real_stdio_mcp_starts_device_and_cleans_on_disconnect(
    config: DeviceConfig, tmp_path: Path
) -> None:
    """Real server process and protocol; fake external executables, no model calls."""
    stopped = tmp_path / "stopped"
    launch = config.host_out / "bin/launch_cvd"
    stop = config.host_out / "bin/stop_cvd"
    launch.write_text(f"#!{sys.executable}\nprint('started')\n")
    stop.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\n"
        f"Path({str(stopped)!r}).write_text('stopped')\n"
    )
    adb = tmp_path / "adb"
    adb.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "args=sys.argv[1:]\n"
        "if args[-1:] == ['sys.boot_completed']: print('1')\n"
        "elif args[-3:] == ['pm','path','android']: print('package:android')\n"
        "elif args[-1:] == ['ro.build.version.sdk']: print('36')\n"
        "elif args[-1:] == ['ro.product.cpu.abilist']: print('arm64-v8a')\n"
        "elif args[-1:] == ['ro.build.fingerprint']: print('fixture')\n"
        "elif 'install' in args: print('Success')\n"
        "else: print('ok')\n"
    )
    for executable in (launch, stop, adb):
        executable.chmod(0o700)
    config.adb = str(adb)
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "input.apk").write_bytes(b"fixture")
    generated = write_config(config, shared, tmp_path / "connection")
    connection = load_user_mcp_configs(generated)[0]
    assert connection.command
    params = StdioServerParameters(
        command=connection.command, args=connection.args, env=connection.env
    )
    async with (
        stdio_client(params) as (reader, writer),
        ClientSession(reader, writer) as session,
    ):
        await session.initialize()
        status = await session.call_tool("android_status", {})
        assert not status.isError
        assert status.structuredContent and status.structuredContent["sdk"] == "36"
        installed = await session.call_tool("android_install", {"relative_apk": "input.apk"})
        assert not installed.isError
        assert not stopped.exists()
    assert stopped.read_text() == "stopped"
