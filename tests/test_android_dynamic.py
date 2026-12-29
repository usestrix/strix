"""Persistent Android lifecycle and the normal Strix MCP integration."""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.request import Request, urlopen

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from strix.android import frida as android_frida
from strix.android import mcp, proxy, redroid
from strix.android.configure import write_config
from strix.android.device import AndroidDevice, DeviceConfig
from strix.tools.mcp.loader import load_user_mcp_configs


SERIAL = "127.0.0.1:45678"
IMAGE = "redroid/redroid@sha256:" + "ab" * 32
GUEST_BOOT_ID = "11111111-2222-3333-4444-555555555555"


@pytest.fixture(autouse=True)
def linux_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """Runtime rules depend on the host OS; pin the Linux (microVM) rules for every test."""
    monkeypatch.setattr(redroid, "DOCKER_VM_HOST", False)


@pytest.fixture
def config(tmp_path: Path) -> DeviceConfig:
    return DeviceConfig(image=IMAGE, runtime=redroid.KATA_RUNTIME, state_dir=tmp_path / "state")


@pytest.fixture
def commands(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    calls: list[list[str]] = []
    monkeypatch.setattr(shutil, "which", lambda name: f"/fake/{name}")

    def run(args: list[str], _env: dict[str, str], _timeout: int = 30) -> str:
        calls.append(args)
        if args[1] == "run":
            return f"236 binder\n{GUEST_BOOT_ID}\n"
        if args[1] == "inspect":
            return "sha256:" + "cd" * 32
        if args[1] == "port":
            return SERIAL
        if args[1] == "connect":
            return f"connected to {SERIAL}"
        return ""

    monkeypatch.setattr(redroid, "command", run)

    def start_reaper(session: AndroidDevice) -> None:
        def wait(timeout: int) -> int:
            assert timeout == 130 and session._stop
            try:
                redroid.command(session._stop, session.env, 120)
                session.metadata.update(status="closed", cleanup="removed")
            except ValueError as error:
                session.metadata.update(cleanup="unconfirmed", cleanup_error=str(error))
            session._record()
            return 0

        monkeypatch.setattr(session, "_reaper", SimpleNamespace(wait=wait))

    monkeypatch.setattr(AndroidDevice, "_start_reaper", start_reaper)
    monkeypatch.setattr(
        redroid,
        "wait_for_boot",
        lambda *_a: {"fingerprint": "fixture", "abis": ["arm64-v8a"], "sdk": "36"},
    )
    return calls


def test_redroid_lifetime_is_owned_and_persistent(
    config: DeviceConfig, commands: list[list[str]]
) -> None:
    session = AndroidDevice(config)
    info = session.start()
    assert info["sdk"] == "36"
    assert info["runtime"] == redroid.KATA_RUNTIME
    assert info["image"] == IMAGE and info["image_id"] == "sha256:" + "cd" * 32
    assert commands[0][:5] == [
        "/fake/docker",
        "run",
        "--rm",
        f"--runtime={redroid.KATA_RUNTIME}",
        "--pull=never",
    ]
    assert IMAGE in commands[0]
    assert commands[1] == [
        "/fake/docker",
        "create",
        "--name",
        session.run_id,
        f"--runtime={redroid.KATA_RUNTIME}",
        "--cap-add=ALL",
        "--tmpfs=/data:rw,exec,suid,dev",
        f"--entrypoint={redroid.BOOTSTRAP_LINKER}",
        "--env=LD_LIBRARY_PATH=/system/lib64/bootstrap",
        "--pull=never",
        "--publish",
        "127.0.0.1::5555",
        "--cpus=2",
        "--memory=3072m",
        "--",
        IMAGE,
        "/system/bin/sh",
        "-c",
        redroid.GUEST_INIT,
        "init",
        "androidboot.use_memfd=1",
        "androidboot.redroid_gpu_mode=guest",
    ]
    assert commands[-1] == ["/fake/adb", "connect", SERIAL]
    assert session.serial == SERIAL
    started = len(commands)
    assert session.start() is info and len(commands) == started
    session.close()
    assert commands[-2:] == [
        ["/fake/adb", "disconnect", SERIAL],
        ["/fake/docker", "rm", "--force", "--volumes", session.run_id],
    ]
    assert json.loads((session.directory / "device.json").read_text())["cleanup"] == "removed"
    session.close()
    assert len(commands) == started + 2
    with pytest.raises(ValueError, match="fresh scan"):
        session.start()


def test_concurrent_scans_own_separate_containers(
    config: DeviceConfig, commands: list[list[str]]
) -> None:
    first, second = AndroidDevice(config), AndroidDevice(config)
    first.start()
    second.start()
    first.close()
    assert commands[-1][-1] == first.run_id != second.run_id
    assert second.metadata["status"] == "ready"
    second.close()
    assert commands[-1][-1] == second.run_id


def test_failed_boot_cleans_owned_device(
    config: DeviceConfig, commands: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_args: Any) -> None:
        raise ValueError("boot failed")

    monkeypatch.setattr(redroid, "wait_for_boot", fail)
    session = AndroidDevice(config)
    with pytest.raises(ValueError, match="boot failed"):
        session.start()
    assert commands[-1] == ["/fake/docker", "rm", "--force", "--volumes", session.run_id]
    assert session.metadata["error"] == "boot failed"


def test_failed_cleanup_is_explicit(
    config: DeviceConfig, commands: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    session = AndroidDevice(config)
    session.start()

    def fail(*_args: Any, **_kwargs: Any) -> str:
        raise ValueError("stop failed")

    monkeypatch.setattr(redroid, "command", fail)
    with pytest.raises(ValueError, match="stop failed"):
        session.close()
    assert session.metadata["cleanup"] == "unconfirmed"
    assert session.metadata["cleanup_command"][-1] == session.run_id
    assert commands


@pytest.mark.parametrize("missing", ["adb", "docker"])
def test_missing_tools_never_removes_a_container(
    missing: str, config: DeviceConfig, commands: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None if name == missing else f"/fake/{name}")
    session = AndroidDevice(config)
    with pytest.raises(ValueError, match=f"{missing} is missing"):
        session.start()
    session.close()
    assert not commands


@pytest.fixture
def tools(config: DeviceConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> mcp.DeviceTools:
    session = AndroidDevice(config)
    session.directory.mkdir(parents=True)
    session.serial = SERIAL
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

    def adb(*args: Any, **_kwargs: Any) -> bytes:
        calls.append(args)
        return b"Success\n"

    monkeypatch.setattr(tools.device, "adb", adb)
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

    monkeypatch.setattr(subprocess, "run", run)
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
        (b"partial output", b"", "adb exited 1: partial output"),
        (b"", b"", "adb exited 1: no output"),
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
        subprocess,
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

    def adb(*args: Any, **_kwargs: Any) -> bytes:
        calls.append(args)
        return b""

    monkeypatch.setattr(tools.device, "adb", adb)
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
        "android_proxy_start",
        "android_proxy_stop",
        "android_proxy_requests",
        "android_proxy_view",
        "android_frida_ps",
        "android_frida_start",
        "android_frida_messages",
        "android_frida_stop",
    }
    result = await server.call_tool("android_screenshot", {})
    assert not isinstance(result, dict)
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


@pytest.mark.skipif(sys.platform == "win32", reason="fake docker and adb are POSIX scripts")
async def test_real_stdio_mcp_starts_device_and_cleans_on_disconnect(
    config: DeviceConfig, tmp_path: Path
) -> None:
    """Real server process and protocol; fake external executables, no model calls."""
    removed = tmp_path / "removed"
    docker = tmp_path / "docker"
    docker.write_text(
        f"#!{sys.executable}\nimport sys\nfrom pathlib import Path\n"
        "args=sys.argv[1:]\n"
        f"if args[0] == 'run': print('236 binder\\n{GUEST_BOOT_ID}')\n"
        "elif args[0] == 'inspect': print('sha256:fixture')\n"
        f"elif args[0] == 'port': print({SERIAL!r})\n"
        f"elif args[0] == 'rm': Path({str(removed)!r}).write_text(args[-1])\n"
    )
    adb = tmp_path / "adb"
    adb.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "args=sys.argv[1:]\n"
        "if args[0] == 'connect': print('connected to ' + args[1])\n"
        "elif args[-1:] == ['sys.boot_completed']: print('1')\n"
        "elif args[-3:] == ['pm','path','android']: print('package:android')\n"
        "elif args[-1:] == ['ro.build.version.sdk']: print('36')\n"
        "elif args[-1:] == ['ro.product.cpu.abilist']: print('arm64-v8a')\n"
        "elif args[-1:] == ['ro.build.fingerprint']: print('fixture')\n"
        "elif 'install' in args: print('Success')\n"
        "else: print('ok')\n"
    )
    for executable in (docker, adb):
        executable.chmod(0o700)
    config.docker, config.adb = str(docker), str(adb)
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
        assert status.structuredContent["serial"] == SERIAL
        assert not removed.exists()
    assert removed.read_text().startswith("strix")


@pytest.mark.parametrize("raw", ["0.0.0.0:5555", "127.0.0.1:0", "127.0.0.1:65536", ""])
def test_redroid_rejects_invalid_adb_binding(raw: str) -> None:
    with pytest.raises(ValueError, match="loopback-only"):
        redroid.instance_serial(raw)


def test_redroid_waits_for_adb(monkeypatch: pytest.MonkeyPatch) -> None:
    responses: list[str | ValueError] = [
        ValueError("connection refused"),
        "not ready",
        "connected to 127.0.0.1:5555",
    ]
    replies = iter(responses)

    def command(args: list[str], _env: dict[str, str], _timeout: int) -> str:
        assert args == ["adb", "connect", "127.0.0.1:5555"]
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(redroid, "command", command)
    monkeypatch.setattr(time, "sleep", lambda _: None)
    redroid.connect_device("adb", "127.0.0.1:5555", {})


def test_redroid_reports_exited_container(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(time, "sleep", lambda _: None)
    monkeypatch.setattr(redroid, "command", lambda *_args: "connection refused")
    with pytest.raises(ValueError, match="binder"):
        redroid.connect_device("adb", "127.0.0.1:5555", {}, lambda: False)


def test_redroid_connect_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = iter([0, 0, 91])
    monkeypatch.setattr(time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(time, "sleep", lambda _: None)
    monkeypatch.setattr(redroid, "command", lambda *_args: "connection refused")
    with pytest.raises(ValueError, match="Timed out connecting to redroid"):
        redroid.connect_device("adb", "127.0.0.1:5555", {})


def test_host_children_ignore_a_strix_package_in_the_scan_directory(
    config: DeviceConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shared = tmp_path / "shared"
    planted = shared / "strix"
    planted.mkdir(parents=True)
    (planted / "__init__.py").write_text("raise SystemExit('planted strix package ran')\n")
    monkeypatch.chdir(shared)
    connection = json.loads(write_config(config, shared, tmp_path / "connection").read_text())[0]
    launched: list[list[str]] = []
    session = AndroidDevice(config)
    session.directory.mkdir(parents=True)
    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "Popen", lambda args, **_: launched.append(args))
        session._start_reaper()
    os.close(session._lifetime_fd or -1)

    for args in ([connection["command"], *connection["args"][:3], "--help"], launched[0][:4]):
        result = subprocess.run(args, capture_output=True, text=True, check=False)  # noqa: S603
        assert "planted" not in result.stdout + result.stderr


@pytest.mark.parametrize(
    "bad_runtime",
    [
        "",
        "   ",
        "runc",
        "RUNC",
        "crun",
        "youki",
        "nvidia",
        "sysbox-runc",
        "runsc",
        "io.containerd.runc.v2",
        "io.containerd.runsc.v1",
        "--privileged",
        "kata;id",
    ],
)
def test_device_config_rejects_non_microvm_runtimes(bad_runtime: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="microVM"):
        DeviceConfig(image=IMAGE, runtime=bad_runtime, state_dir=tmp_path / "state")


@pytest.mark.parametrize(
    "good_runtime",
    ["io.containerd.kata.v2", "kata", "kata-qemu", "kata-clh", "io.containerd.kata-fc.v2"],
)
def test_device_config_accepts_microvm_runtimes(good_runtime: str, tmp_path: Path) -> None:
    cfg = DeviceConfig(image=IMAGE, runtime=good_runtime, state_dir=tmp_path / "state")
    assert cfg.runtime == good_runtime


def test_docker_vm_hosts_use_the_default_runtime(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, commands: list[list[str]]
) -> None:
    monkeypatch.setattr(redroid, "DOCKER_VM_HOST", True)
    monkeypatch.setattr(redroid, "host_boot_id", lambda: None)
    assert redroid.validate_runtime("runc") == "runc"
    session = AndroidDevice(DeviceConfig(image=IMAGE, runtime="", state_dir=tmp_path / "state"))
    try:
        assert session.start()["runtime"] == ""
        assert not any(arg.startswith("--runtime") for arg in commands[0] + commands[1])
        assert "--privileged" in commands[1] and "--volume=/data" in commands[1]
        assert redroid.GUEST_INIT not in commands[1]
    finally:
        session.close()


def test_boot_wait_retries_adb_commands_dropped_before_adbd_is_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    replies: list[str | Exception] = [
        "",
        ValueError("adb exited 1: error: closed"),
        subprocess.TimeoutExpired(["adb"], 30),
        "1",
        "package:/system",
    ]

    def command(args: list[str], _env: dict[str, str], _timeout: int = 30) -> str:
        if args[1:3] == ["shell", "getprop"] and args[3] != "sys.boot_completed":
            return "35"
        reply = replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(redroid, "command", command)
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)
    assert redroid.wait_for_boot(["adb"], {})["sdk"] == "35"


def test_reaper_cleans_up_when_its_stdin_lifetime_pipe_closes(tmp_path: Path) -> None:
    state = tmp_path / "device.json"
    state.write_text(json.dumps({"cleanup_command": [sys.executable, "-c", "pass"]}))
    session = AndroidDevice(
        DeviceConfig(image=IMAGE, runtime=redroid.KATA_RUNTIME, state_dir=tmp_path / "state")
    )
    session.directory = tmp_path
    session._start_reaper()
    assert session._reaper is not None and session._reaper.poll() is None
    os.close(session._lifetime_fd or -1)
    assert session._reaper.wait(timeout=30) == 0
    assert json.loads(state.read_text())["cleanup"] == "removed"


def test_install_bypasses_low_target_sdk_block_only_on_android_14_plus() -> None:
    assert redroid.install_flags("35") == ["-r", "--bypass-low-target-sdk-block"]
    assert redroid.install_flags("33") == ["-r"]
    assert redroid.install_flags("") == ["-r"]


def test_probe_rejects_runtime_sharing_host_kernel(monkeypatch: pytest.MonkeyPatch) -> None:
    host_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    monkeypatch.setattr(redroid, "host_boot_id", lambda: host_id)
    monkeypatch.setattr(redroid, "command", lambda *_a, **_k: f"236 binder\n{host_id}\n")
    with pytest.raises(ValueError, match="shares the host kernel"):
        redroid.probe_guest_kernel("/fake/docker", IMAGE, "kata-alias", {})


def test_probe_rejects_missing_guest_boot_id_on_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redroid, "host_boot_id", lambda: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    monkeypatch.setattr(redroid, "command", lambda *_a, **_k: "236 binder\n")
    with pytest.raises(ValueError, match="shares the host kernel"):
        redroid.probe_guest_kernel("/fake/docker", IMAGE, redroid.KATA_RUNTIME, {})


def test_probe_rejects_guest_kernel_without_binder(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redroid, "host_boot_id", lambda: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    monkeypatch.setattr(redroid, "command", lambda *_a, **_k: f"1 mem\n{GUEST_BOOT_ID}\n")
    with pytest.raises(ValueError, match="does not provide Android binder"):
        redroid.probe_guest_kernel("/fake/docker", IMAGE, redroid.KATA_RUNTIME, {})


def test_custom_runtime_is_persisted_and_passed_to_docker(
    tmp_path: Path, commands: list[list[str]]
) -> None:
    custom = DeviceConfig(image=IMAGE, runtime="kata-clh", state_dir=tmp_path / "state")
    shared = tmp_path / "shared"
    shared.mkdir()
    write_config(custom, shared, tmp_path / "connection")
    saved = json.loads((tmp_path / "connection" / "device.json").read_text())
    assert saved["runtime"] == "kata-clh"
    session = AndroidDevice(custom)
    try:
        info = session.start()
        assert info["runtime"] == "kata-clh"
        assert "--runtime=kata-clh" in commands[0]
        assert "--runtime=kata-clh" in commands[1]
    finally:
        session.close()


def test_device_config_validates_upstream_proxy_and_frida_server(tmp_path: Path) -> None:
    server_bin = tmp_path / "frida-server-android-arm64"
    server_bin.write_bytes(b"ELF")
    cfg = DeviceConfig(
        image=IMAGE,
        runtime=redroid.KATA_RUNTIME,
        state_dir=tmp_path / "state",
        frida_server=server_bin,
        upstream_proxy="http://127.0.0.1:48080/",
    )
    assert cfg.upstream_proxy == "127.0.0.1:48080"
    assert cfg.frida_server == server_bin.resolve()
    for bad in ("not-a-proxy", "127.0.0.1:0", "127.0.0.1:70000", "bad host:8080"):
        with pytest.raises(ValueError, match="upstream_proxy"):
            DeviceConfig(
                image=IMAGE,
                runtime=redroid.KATA_RUNTIME,
                state_dir=tmp_path / "state",
                upstream_proxy=bad,
            )


def test_proxy_captures_plain_http_and_filters_requests(tmp_path: Path) -> None:
    class Upstream(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            size = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(size)
            payload = gzip.compress(b"echo:" + body)
            self.send_response(201)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, _fmt: str, *_args: object) -> None:
            pass

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    up_thread = mcp.threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()
    cap = proxy.CaptureProxy(tmp_path)
    try:
        port = cap.start()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(
                "POST",
                f"http://127.0.0.1:{upstream.server_port}/api/login",
                body=b"user=alice",
                headers={"Host": f"127.0.0.1:{upstream.server_port}", "X-Token": "secret123"},
            )
            reply = conn.getresponse()
            assert reply.status == 201
            assert gzip.decompress(reply.read()) == b"echo:user=alice"
        finally:
            conn.close()

        entries = cap.list_requests(host="127.0.0.1", path="/api/login", method="POST", status=201)
        assert len(entries) == 1
        assert entries[0]["tls"] is False and entries[0]["mitm"] is False
        detail = cap.view_request(entries[0]["id"])
        assert detail["request_body"] == "user=alice"
        assert detail["response_body"] == "echo:user=alice"
        assert ["X-Token", "secret123"] in detail["request_headers"]
        assert json.loads(cap.log_path.read_text().splitlines()[0])["status_code"] == 201
        assert cap.list_requests(status=404) == []
    finally:
        cap.stop()
        upstream.shutdown()
        upstream.server_close()
        up_thread.join(timeout=5)


def test_proxy_mitm_and_passthrough_handle_https_traffic(tmp_path: Path) -> None:
    # Reuse a separate CA to sign an HTTPS test upstream server.
    upstream_ca = proxy.ProxyCA(tmp_path / "upstream")
    upstream_ctx = upstream_ca.server_context_for("127.0.0.1")

    class HttpsUpstream(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            body = f"path={self.path}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _fmt: str, *_args: object) -> None:
            pass

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), HttpsUpstream)
    upstream.socket = upstream_ctx.wrap_socket(upstream.socket, server_side=True)
    up_thread = mcp.threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    cap = proxy.CaptureProxy(tmp_path / "capture", mitm=True)
    try:
        proxy_port = cap.start()
        client_ctx = ssl.create_default_context(cafile=str(cap.ca.ca_cert_path))
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as raw:
            raw.sendall(
                f"CONNECT 127.0.0.1:{upstream.server_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{upstream.server_port}\r\n\r\n".encode("ascii")
            )
            assert raw.recv(1024).startswith(b"HTTP/1.1 200")
            with client_ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls_sock:
                tls_sock.sendall(
                    b"GET /v1/profile HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                )
                response = b""
                while chunk := tls_sock.recv(4096):
                    response += chunk
            assert b"path=/v1/profile" in response

        entries = cap.list_requests(path="/v1/profile")
        assert len(entries) == 1
        assert entries[0]["tls"] is True and entries[0]["mitm"] is True
        detail = cap.view_request(entries[0]["id"])
        assert detail["response_body"] == "path=/v1/profile"

        # Now verify passthrough mode tunnels without MITM.
        cap.passthrough_hosts = ("127.0.0.1",)
        passthrough_ctx = ssl.create_default_context(cafile=str(upstream_ca.ca_cert_path))
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as raw:
            raw.sendall(
                f"CONNECT 127.0.0.1:{upstream.server_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{upstream.server_port}\r\n\r\n".encode("ascii")
            )
            assert raw.recv(1024).startswith(b"HTTP/1.1 200")
            with passthrough_ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls_sock:
                tls_sock.sendall(
                    b"GET /pinned HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                )
                response = b""
                while chunk := tls_sock.recv(4096):
                    response += chunk
            assert b"path=/pinned" in response

        connect_entries = cap.list_requests(method="CONNECT")
        assert len(connect_entries) == 1
        assert connect_entries[0]["mitm"] is False
    finally:
        cap.stop()
        upstream.shutdown()
        upstream.server_close()
        up_thread.join(timeout=5)


def test_proxy_manager_wires_adb_reverse_ca_and_global_proxy(
    tools: mcp.DeviceTools, monkeypatch: pytest.MonkeyPatch
) -> None:
    adb_calls: list[tuple[Any, ...]] = []

    def fake_adb(*args: Any, **_kwargs: Any) -> bytes:
        adb_calls.append(args)
        if args[0] == "shell" and "strix-cacerts" in str(args[1]):
            return b"STORES: system conscrypt\n"
        return b""

    monkeypatch.setattr(tools.device, "adb", fake_adb)
    try:
        started = tools.proxy_start(install_ca=True)
        port = started["host_port"]
        assert started["proxy_url"] == f"http://127.0.0.1:{port}"
        assert started["ca_installed"] is True
        assert started["ca_stores"] == ["system", "conscrypt"]
        assert len(started["ca_hash"]) == 8
        assert ("reverse", f"tcp:{port}", f"tcp:{port}") in adb_calls
        assert (
            "shell",
            "settings",
            "put",
            "global",
            "http_proxy",
            f"127.0.0.1:{port}",
        ) in adb_calls
        stopped = tools.proxy_stop()
        assert stopped["stopped"] is True
        assert ("shell", "settings", "put", "global", "http_proxy", ":0") in adb_calls
        assert ("reverse", "--remove", f"tcp:{port}") in adb_calls
    finally:
        tools.close()


def test_frida_resolve_server_handles_file_dir_and_compressed(tmp_path: Path) -> None:
    compressed = tmp_path / "frida-server-16.5.9-android-arm64.xz"
    compressed.write_bytes(b"xz")
    with pytest.raises(ValueError, match="compressed"):
        android_frida.resolve_frida_server(compressed, ["arm64-v8a"])

    bins_dir = tmp_path / "frida-bins"
    bins_dir.mkdir()
    (bins_dir / "frida-server-16.5.9-android-arm64.xz").write_bytes(b"xz")
    arm64_bin = bins_dir / "frida-server-16.5.9-android-arm64"
    x86_bin = bins_dir / "frida-server-16.5.9-android-x86_64"
    arm64_bin.write_bytes(b"elf64")
    x86_bin.write_bytes(b"elfx64")

    assert android_frida.resolve_frida_server(bins_dir, ["arm64-v8a", "armeabi-v7a"]) == arm64_bin
    assert android_frida.resolve_frida_server(bins_dir, ["x86_64"]) == x86_bin
    with pytest.raises(ValueError, match="android-x86"):
        android_frida.resolve_frida_server(bins_dir, ["x86"])


def test_frida_missing_host_package_gives_clear_error(
    tools: mcp.DeviceTools, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing(_name: str) -> Any:
        raise ImportError("No module named 'frida'")

    monkeypatch.setattr(android_frida.importlib, "import_module", missing)
    with pytest.raises(ValueError, match="Install the Python 'frida' package"):
        tools.frida_ps()


def _make_fake_frida() -> tuple[Any, Any, list[str]]:
    class FakeScript:
        def __init__(self, source: str) -> None:
            self.source = source
            self.handlers: dict[str, Any] = {}
            self.unloaded = False

        def on(self, event: str, callback: Any) -> None:
            self.handlers[event] = callback

        def load(self) -> None:
            cb = self.handlers.get("message")
            if cb:
                cb({"type": "send", "payload": {"hook": self.source}}, b"\xde\xad")

        def unload(self) -> None:
            self.unloaded = True

    class FakeSession:
        def __init__(self, pid: int) -> None:
            self.pid = pid
            self.handlers: dict[str, Any] = {}
            self.detached = False
            self.scripts: list[FakeScript] = []

        def on(self, event: str, callback: Any) -> None:
            self.handlers[event] = callback

        def create_script(self, source: str) -> FakeScript:
            script = FakeScript(source)
            self.scripts.append(script)
            return script

        def detach(self) -> None:
            self.detached = True

    class FakeRemote:
        def __init__(self) -> None:
            self.resumed: list[int] = []
            self.sessions: list[FakeSession] = []

        def enumerate_processes(self) -> list[Any]:
            return [
                SimpleNamespace(pid=420, name="target.app", identifier="com.example.target"),
                SimpleNamespace(pid=1, name="init", identifier=None),
            ]

        def spawn(self, argv: list[str]) -> int:
            assert argv == ["com.example.target"]
            return 9001

        def attach(self, target: Any) -> FakeSession:
            pid = target if isinstance(target, int) else 420
            sess = FakeSession(pid)
            self.sessions.append(sess)
            return sess

        def resume(self, pid: int) -> None:
            self.resumed.append(pid)

    fake_remote = FakeRemote()
    removed_addresses: list[str] = []

    class FakeManager:
        def add_remote_device(self, address: str) -> FakeRemote:
            assert address.startswith("127.0.0.1:")
            return fake_remote

        def remove_remote_device(self, address: str) -> None:
            removed_addresses.append(address)

    fake_mod = SimpleNamespace(__version__="16.5.9", get_device_manager=FakeManager)
    return fake_mod, fake_remote, removed_addresses


def test_frida_lifecycle_ps_spawn_attach_messages_and_cleanup(
    tools: mcp.DeviceTools, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    frida_bin = tmp_path / "frida-server-16.5.9-android-arm64"
    frida_bin.write_bytes(b"ELF")
    tools.device.config.frida_server = frida_bin
    tools.device.metadata["abis"] = ["arm64-v8a"]

    adb_calls: list[tuple[Any, ...]] = []
    server_started = False

    def fake_adb(*args: Any, **_kwargs: Any) -> bytes:
        nonlocal server_started
        adb_calls.append(args)
        if args[0] == "shell" and "/proc/net/tcp" in str(args[1]):
            return b"listening\n" if server_started else b""
        if args[0] == "shell" and "strix-frida-server" in str(args[1]):
            server_started = True
        return b""

    monkeypatch.setattr(tools.device, "adb", fake_adb)
    fake_frida_mod, fake_remote, removed_addresses = _make_fake_frida()
    monkeypatch.setattr(android_frida.importlib, "import_module", lambda _name: fake_frida_mod)

    try:
        procs = tools.frida_ps()
        assert [p["pid"] for p in procs] == [1, 420]
        assert procs[1]["identifier"] == "com.example.target"
        assert ("push", str(frida_bin), android_frida.DEVICE_FRIDA_PATH) in adb_calls

        spawned = tools.frida_start(
            "com.example.target", script="send('spawned')", mode="spawn", wait_seconds=0
        )
        assert spawned["pid"] == 9001
        assert fake_remote.resumed == [9001]
        assert spawned["messages"][0]["payload"] == {"hook": "send('spawned')"}
        assert spawned["messages"][0]["data_hex"] == "dead"
        evidence = Path(spawned["evidence_path"])
        assert evidence.is_file()

        script_file = tools.shared_dir / "hook.js"
        script_file.write_text("send('attached')")
        attached = tools.frida_start(
            "com.example.target", script_path="hook.js", mode="attach", wait_seconds=0
        )
        assert attached["pid"] == 420

        with pytest.raises(ValueError, match="relative"):
            tools.frida_start("com.example.target", script_path="../escape.js")
        with pytest.raises(ValueError, match="exactly one"):
            tools.frida_start("com.example.target", script="a", script_path="hook.js")

        cleared = tools.frida_messages(spawned["session_id"], clear=True)
        assert len(cleared["messages"]) == 1
        assert tools.frida_messages(spawned["session_id"])["messages"] == []
        # Evidence on disk remains intact after clearing the in-memory queue.
        assert json.loads(evidence.read_text().splitlines()[0])["data_hex"] == "dead"

        stopped = tools.frida_stop(spawned["session_id"])
        assert stopped == {"stopped": [spawned["session_id"]]}
        assert fake_remote.sessions[0].detached is True
    finally:
        tools.close()

    assert fake_remote.sessions[1].detached is True
    assert removed_addresses and removed_addresses[0].startswith("127.0.0.1:")
    assert any(call[:2] == ("forward", "--remove") for call in adb_calls)
