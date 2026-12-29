"""Persistent Android lifecycle and the normal Strix MCP integration."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.request import Request, urlopen

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from strix.android import mcp, redroid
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
