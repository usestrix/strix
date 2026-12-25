from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from strix.config.settings import DEFAULT_MAX_TURNS, ActionApprovalSettings
from strix.core.action_approvals import ActionApprovalGuard
from strix.interface.tui import runtime as go_tui
from strix.interface.tui import sidecar
from strix.interface.tui.backend import server as server_module
from strix.interface.tui.backend.protocol import PROTOCOL_CAPABILITIES
from strix.interface.tui.runtime import GoTuiRuntime
from strix.report.state import ReportState


def args() -> argparse.Namespace:
    return argparse.Namespace(
        needs_setup=True,
        targets_info=[],
        instruction=None,
        scan_mode="deep",
        max_budget_usd=None,
        max_turns=DEFAULT_MAX_TURNS,
        scope_mode="auto",
        diff_base=None,
        local_sources=[],
        diff_scope={"active": False},
        user_explicit_instruction=None,
        run_name="test-run",
    )


@pytest.mark.parametrize(
    "event_type,decision,expected",
    [
        ("requested", "pending", "Waiting for approval: test (deletes data)"),
        ("resolved", "approved", "Approved by you"),
        ("resolved", "denied", "Denied by you"),
        ("resolved", "timed_out", "Blocked: no answer within 5 minutes"),
        ("blocked", "blocked", "Blocked automatically (deletes data)"),
        ("checked", "allowed", None),
    ],
)
def test_approval_events_record_transcript_and_notify(
    event_type: str, decision: str, expected: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = GoTuiRuntime(args())
    runtime.coordinator.action_approvals = ActionApprovalGuard(ActionApprovalSettings())
    notifications: list[bool] = []
    monkeypatch.setattr(runtime.controller, "notify_changed", lambda: notifications.append(True))
    runtime.capture_approval(
        {
            "type": event_type,
            "decision": decision,
            "agent_id": "acting",
            "summary": "test",
            "risky": True,
            "category": "deletes_data",
            "decided_by": "terminal",
        }
    )
    assert notifications == [True]
    if expected is None:
        assert not runtime.live_view.events
    else:
        assert runtime.live_view.events[0]["agent_id"] == "acting"
        assert runtime.live_view.events[0]["data"]["content"] == expected


def test_binary_command_prefers_packaged_sidecar(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    sidecar = tmp_path / "strix-tui"
    sidecar.write_text("binary")
    monkeypatch.setattr(go_tui, "tui_source_dir", lambda: tmp_path / "tui-src")
    monkeypatch.setattr(go_tui, "get_strix_resource_path", lambda *_parts: sidecar)
    monkeypatch.setattr(
        shutil,
        "which",
        lambda _name: pytest.fail("PATH lookup should not run"),
    )

    assert GoTuiRuntime.binary_command() == [str(sidecar)]


def test_binary_command_prefers_current_source_over_packaged_sidecar(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    source = tmp_path / "tui-src"
    source.mkdir()
    (source / "go.mod").write_text("module test\n")
    sidecar = tmp_path / "strix-tui"
    sidecar.write_text("stale")
    monkeypatch.setattr(go_tui, "tui_source_dir", lambda: tmp_path / "tui-src")
    monkeypatch.setattr(go_tui, "get_strix_resource_path", lambda *_parts: sidecar)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/go" if name == "go" else None)

    assert GoTuiRuntime.binary_command() == ["go", "run", "./cmd/strix-tui"]


def test_binary_command_reports_missing_sidecar(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    monkeypatch.setattr(go_tui, "get_strix_resource_path", lambda *_parts: tmp_path / "missing")
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setattr(go_tui, "tui_source_dir", lambda: tmp_path / "tui-src")

    with pytest.raises(RuntimeError, match="Bubble Tea TUI binary not found"):
        GoTuiRuntime.binary_command()


def test_binary_command_ignores_unconstrained_path_sidecar(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    monkeypatch.setattr(go_tui, "get_strix_resource_path", lambda *_parts: tmp_path / "missing")
    monkeypatch.setattr(go_tui, "tui_source_dir", lambda: tmp_path / "tui-src")
    monkeypatch.setattr(shutil, "which", lambda _name: "/untrusted/path/strix-tui")

    with pytest.raises(RuntimeError, match="Bubble Tea TUI binary not found"):
        GoTuiRuntime.binary_command()


def test_child_environment_excludes_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "openai-secret")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "aws-id")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "aws-token")
    monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/aws-token")
    monkeypatch.setenv("VERTEXAI_CREDENTIALS", '{"private_key":"secret"}')
    monkeypatch.setenv("STRIX_TUI_TOKEN", "stale-transport-token")
    monkeypatch.setenv("TERM", "xterm-256color")

    env = sidecar.child_environment()

    assert env["TERM"] == "xterm-256color"
    assert "OPENAI_API_KEY" not in env
    assert "AWS_ACCESS_KEY_ID" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "AWS_SESSION_TOKEN" not in env
    assert "AWS_WEB_IDENTITY_TOKEN_FILE" not in env
    assert "VERTEXAI_CREDENTIALS" not in env
    assert "STRIX_TUI_TOKEN" not in env


def test_accept_authenticated_connection() -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    address = listener.getsockname()

    def connect() -> None:
        with socket.create_connection(address) as connection:
            connection.sendall(b"one-use-token")

    thread = threading.Thread(target=connect)
    thread.start()
    connection = sidecar._accept_authenticated_connection(listener, "one-use-token")
    connection.close()
    listener.close()
    thread.join()


def test_rejects_invalid_connection_token() -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    address = listener.getsockname()

    def connect() -> None:
        with socket.create_connection(address) as connection:
            connection.sendall(b"invalidd-token")

    thread = threading.Thread(target=connect)
    thread.start()
    with pytest.raises(PermissionError, match="authentication failed"):
        sidecar._accept_authenticated_connection(listener, "expected-token")
    listener.close()
    thread.join()


@pytest.mark.asyncio
async def test_windows_transport_launches_without_inherited_fd() -> None:
    child = """
import os
import socket

host, port = os.environ["STRIX_TUI_ADDR"].rsplit(":", 1)
with socket.create_connection((host, int(port))) as connection:
    connection.sendall(os.environ["STRIX_TUI_TOKEN"].encode("ascii"))
"""
    env = os.environ.copy()
    env.pop("STRIX_TUI_FD", None)

    process, connection = await sidecar._launch_windows_tui_process(
        [sys.executable, "-c", child], env, None
    )
    connection.close()

    assert await sidecar.wait_process(process) == 0


_CONNECT_AFTER_DELAY = """
import os
import socket
import sys
import time

time.sleep(float(sys.argv[1]))
host, port = os.environ["STRIX_TUI_ADDR"].rsplit(":", 1)
with socket.create_connection((host, int(port))) as connection:
    connection.sendall(os.environ["STRIX_TUI_TOKEN"].encode("ascii"))
"""


@pytest.mark.asyncio
async def test_windows_transport_waits_for_a_child_that_is_still_compiling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sidecar, "_WINDOWS_AUTH_TIMEOUT", 0.1)

    process, connection = await sidecar._launch_windows_tui_process(
        [sys.executable, "-c", _CONNECT_AFTER_DELAY, "1"], os.environ.copy(), None, 30.0
    )
    connection.close()

    assert await sidecar.wait_process(process) == 0


@pytest.mark.asyncio
async def test_windows_transport_keeps_the_short_limit_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sidecar, "_WINDOWS_AUTH_TIMEOUT", 0.1)

    with pytest.raises(TimeoutError, match="Timed out waiting for the TUI to connect"):
        await sidecar._launch_windows_tui_process(
            [sys.executable, "-c", _CONNECT_AFTER_DELAY, "30"], os.environ.copy(), None
        )


@pytest.mark.asyncio
async def test_windows_transport_fails_fast_when_the_child_exits_before_connecting() -> None:
    launch = sidecar._launch_windows_tui_process(
        [sys.executable, "-c", "raise SystemExit(3)"], os.environ.copy(), None, 120.0
    )

    with pytest.raises(ConnectionError, match="status 3"):
        await asyncio.wait_for(launch, timeout=30)


def test_cancelled_windows_launch_does_not_hold_up_shutdown() -> None:
    async def cancel_launch() -> None:
        launch = asyncio.create_task(
            sidecar._launch_windows_tui_process(
                [sys.executable, "-c", _CONNECT_AFTER_DELAY, "120"],
                os.environ.copy(),
                None,
                120.0,
            )
        )
        await asyncio.sleep(0.5)
        launch.cancel()
        with pytest.raises(asyncio.CancelledError):
            await launch

    started = time.monotonic()
    asyncio.run(cancel_launch())

    assert time.monotonic() - started < 30


async def _receive_exactly(connection: socket.socket, size: int) -> bytes:
    result = b""
    while len(result) < size:
        chunk = await asyncio.get_running_loop().sock_recv(connection, size - len(result))
        if not chunk:
            raise EOFError
        result += chunk
    return result


async def _receive_message(connection: socket.socket) -> dict[str, Any]:
    size = struct.unpack(">I", await _receive_exactly(connection, 4))[0]
    message: dict[str, Any] = json.loads(await _receive_exactly(connection, size))
    return message


async def _send_message(connection: socket.socket, message: dict[str, Any]) -> None:
    raw = json.dumps(message).encode()
    await asyncio.get_running_loop().sock_sendall(connection, struct.pack(">I", len(raw)) + raw)


@pytest.mark.asyncio
async def test_runtime_prepares_state_before_launch_and_scans_only_after_ready(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime_args = args()
    runtime_args.needs_setup = False
    runtime = GoTuiRuntime(runtime_args)
    backend, child = socket.socketpair()
    child.setblocking(False)  # noqa: FBT003
    calls: list[str] = []
    scan_started = asyncio.Event()

    async def launch(
        _command: list[str],
        _env: dict[str, str],
        _cwd: str | None,
        _connect_timeout: float | None,
    ) -> tuple[SimpleNamespace, socket.socket]:
        return SimpleNamespace(returncode=None), backend

    async def wait_process(_process: object) -> int:
        await scan_started.wait()
        return 0

    def init_state() -> None:
        calls.append("state")

    def start_scan() -> None:
        calls.append("scan")
        scan_started.set()

    async def preflight(_model: str) -> None:
        calls.append("preflight")

    monkeypatch.setattr(runtime, "binary_command", lambda: ["test-sidecar"])
    monkeypatch.setattr(go_tui, "launch_tui_process", launch)
    monkeypatch.setattr(go_tui, "wait_process", wait_process)
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)
    monkeypatch.setattr(go_tui, "persist_current", lambda: calls.append("persist"))
    monkeypatch.setattr(go_tui, "prepare_run", lambda _args: calls.append("prepare"))
    monkeypatch.setattr(go_tui, "telemetry_start", lambda _args: calls.append("telemetry"))
    monkeypatch.setattr(runtime, "init_run_state", init_state)
    monkeypatch.setattr(runtime, "start_scan", start_scan)

    run_task = asyncio.create_task(runtime.run())
    try:
        hello = await _receive_message(child)
        assert hello["type"] == "hello"
        assert calls == ["state"]
        await _send_message(
            child,
            {
                "version": 3,
                "type": "ready",
                "payload": {
                    "capabilities": [
                        "state-revisions",
                        "collection-deltas",
                        "structured-command-errors",
                        "agents-collection",
                        "action-approvals",
                    ]
                },
            },
        )
        await asyncio.wait_for(run_task, timeout=2)
        assert calls == ["state", "scan"]
    finally:
        child.close()
        if not run_task.done():
            run_task.cancel()


def _stub_launch(
    monkeypatch: pytest.MonkeyPatch,
    runtime: GoTuiRuntime,
    command: list[str],
    backend: socket.socket,
) -> list[float | None]:
    connect_timeouts: list[float | None] = []

    async def launch(
        _command: list[str],
        _env: dict[str, str],
        _cwd: str | None,
        connect_timeout: float | None,
    ) -> tuple[SimpleNamespace, socket.socket]:
        connect_timeouts.append(connect_timeout)
        return SimpleNamespace(returncode=0), backend

    async def wait_process(_process: object) -> int:
        return 0

    monkeypatch.setattr(runtime, "binary_command", lambda: command)
    monkeypatch.setattr(runtime, "init_run_state", lambda: None)
    monkeypatch.setattr(runtime, "start_scan", lambda: None)
    monkeypatch.setattr(go_tui, "launch_tui_process", launch)
    monkeypatch.setattr(go_tui, "wait_process", wait_process)
    monkeypatch.setattr(go_tui, "persist_current", lambda: None)
    monkeypatch.setattr(server_module, "_HANDSHAKE_TIMEOUT", 0.05)
    return connect_timeouts


async def _reply_ready_after(child: socket.socket, delay: float) -> None:
    await _receive_message(child)
    await asyncio.sleep(delay)
    await _send_message(
        child,
        {"version": 3, "type": "ready", "payload": {"capabilities": list(PROTOCOL_CAPABILITIES)}},
    )


@pytest.mark.asyncio
async def test_go_run_child_may_compile_past_the_packaged_handshake_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime_args = args()
    runtime_args.needs_setup = False
    runtime = GoTuiRuntime(runtime_args)
    backend, child = socket.socketpair()
    child.setblocking(False)  # noqa: FBT003
    connect_timeouts = _stub_launch(monkeypatch, runtime, ["go", "run", "./cmd/strix-tui"], backend)

    run_task = asyncio.create_task(runtime.run())
    try:
        await asyncio.wait_for(_reply_ready_after(child, 0.2), timeout=2)
        await asyncio.wait_for(run_task, timeout=2)
        assert runtime.server.activated is True
        assert connect_timeouts == [go_tui._GO_RUN_HANDSHAKE_TIMEOUT]
    finally:
        child.close()
        if not run_task.done():
            run_task.cancel()


@pytest.mark.asyncio
async def test_packaged_child_slower_than_handshake_timeout_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime_args = args()
    runtime_args.needs_setup = False
    runtime = GoTuiRuntime(runtime_args)
    backend, child = socket.socketpair()
    child.setblocking(False)  # noqa: FBT003
    connect_timeouts = _stub_launch(monkeypatch, runtime, ["test-sidecar"], backend)

    try:
        with pytest.raises(go_tui.GoTuiPreActivationError, match="Timed out"):
            await asyncio.wait_for(runtime.run(), timeout=2)
        assert connect_timeouts == [None]
    finally:
        child.close()


@pytest.mark.asyncio
async def test_silent_go_run_child_still_times_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime_args = args()
    runtime_args.needs_setup = False
    runtime = GoTuiRuntime(runtime_args)
    backend, child = socket.socketpair()
    child.setblocking(False)  # noqa: FBT003
    _stub_launch(monkeypatch, runtime, ["go", "run", "./cmd/strix-tui"], backend)
    monkeypatch.setattr(go_tui, "_GO_RUN_HANDSHAKE_TIMEOUT", 0.05)

    try:
        with pytest.raises(go_tui.GoTuiPreActivationError, match="Timed out"):
            await asyncio.wait_for(runtime.run(), timeout=2)
    finally:
        child.close()


@pytest.mark.asyncio
async def test_pre_activation_failure_propagates_to_dispatcher(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FailedRuntime:
        async def run(self) -> None:
            raise go_tui.GoTuiPreActivationError("protocol mismatch")

    monkeypatch.setattr(go_tui, "GoTuiRuntime", lambda _args: FailedRuntime())

    with pytest.raises(go_tui.GoTuiPreActivationError, match="protocol mismatch"):
        await go_tui.run_go_tui(args())


@pytest.mark.asyncio
async def test_post_activation_failure_is_surfaced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class ActivatedRuntime:
        async def run(self) -> None:
            raise RuntimeError("sidecar failed after ready")

    monkeypatch.setattr(go_tui, "GoTuiRuntime", lambda _args: ActivatedRuntime())

    with pytest.raises(RuntimeError, match="after ready"):
        await go_tui.run_go_tui(args())


@pytest.mark.asyncio
async def test_setup_preflights_model_before_starting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime_args = args()
    runtime_args.instruction = "CLI instruction"
    runtime = GoTuiRuntime(runtime_args)
    assert runtime.controller.instruction == "CLI instruction"
    runtime.controller.targets = ["https://example.com", "/workspace/mounted"]
    runtime.controller.scan_mode = "quick"
    runtime.controller.instruction = ""
    runtime.controller.max_budget_usd = 8.5
    runtime.controller.max_turns = 321
    runtime.controller.scope_mode = "diff"
    runtime.controller.diff_base = "origin/main"
    calls: list[str] = []

    async def preflight(model: str) -> None:
        assert model == "openrouter/test-model"
        calls.append("preflight")

    monkeypatch.setattr(
        go_tui,
        "load_settings",
        lambda: SimpleNamespace(llm=SimpleNamespace(model="openrouter/test-model")),
    )
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)

    def build(candidate: argparse.Namespace, **_: object) -> None:
        calls.append("targets")
        assert candidate.target == ["https://example.com", "/workspace/mounted"]
        candidate.targets_info = [
            {
                "type": "web",
                "details": {"target_url": "https://example.com"},
                "original": "https://example.com",
            },
            {
                "type": "local_code",
                "details": {"target_path": "/workspace/mounted"},
                "original": "/workspace/mounted",
            },
        ]

    def prepare(candidate: argparse.Namespace) -> None:
        calls.append("prepare")
        assert candidate.max_budget_usd == 8.5
        assert candidate.max_turns == 321
        assert candidate.scope_mode == "diff"
        assert candidate.diff_base == "origin/main"

    monkeypatch.setattr(go_tui, "persist_current", lambda: calls.append("persist"))
    monkeypatch.setattr(go_tui, "build_targets_info", build)
    monkeypatch.setattr(go_tui, "prepare_run", prepare)
    monkeypatch.setattr(go_tui, "telemetry_start", lambda _args: calls.append("telemetry"))
    monkeypatch.setattr(runtime, "init_run_state", lambda: calls.append("state"))
    monkeypatch.setattr(runtime, "start_scan", lambda: calls.append("scan"))

    # The controller runs these two in turn for every setup launch.
    await runtime.ensure_model_verified()
    await runtime.start_from_setup()

    # The same steps, in the same order, as main() takes before a direct launch.
    assert calls == ["preflight", "persist", "targets", "prepare", "telemetry", "state", "scan"]
    assert runtime.args.scan_mode == "quick"
    assert runtime.args.instruction == ""
    assert runtime.args.max_budget_usd == 8.5
    assert runtime.args.max_turns == 321
    assert runtime.args.scope_mode == "diff"
    assert runtime.args.diff_base == "origin/main"


def _setup_model(
    monkeypatch: pytest.MonkeyPatch, model: str | None = "openrouter/test-model"
) -> None:
    monkeypatch.setattr(
        go_tui,
        "load_settings",
        lambda: SimpleNamespace(llm=SimpleNamespace(model=model)),
    )


def _setup_messages(runtime: GoTuiRuntime) -> list[tuple[str, str]]:
    return [(message["level"], message["text"]) for message in runtime.controller.messages]


@pytest.mark.asyncio
async def test_setup_model_check_reports_success_in_the_setup_log(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = GoTuiRuntime(args())
    calls: list[str] = []

    async def preflight(model: str) -> None:
        calls.append(model)

    _setup_model(monkeypatch)
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)

    await runtime.check_setup_model()

    assert calls == ["openrouter/test-model"]
    assert runtime.model_verified is True
    assert _setup_messages(runtime) == [
        ("info", "Verifying model connection..."),
        ("info", "Model connection verified"),
    ]


@pytest.mark.asyncio
async def test_setup_model_check_reports_failure_without_leaving_setup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = GoTuiRuntime(args())

    async def preflight(_model: str) -> None:
        raise TimeoutError("connection timed out")

    _setup_model(monkeypatch)
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)

    await runtime.check_setup_model()

    assert runtime.model_verified is False
    assert runtime.controller.setup_mode is True
    assert runtime.controller.scan_state == "setup"
    assert _setup_messages(runtime)[-1] == (
        "error",
        "Model connection failed: connection timed out",
    )


@pytest.mark.asyncio
async def test_setup_model_check_waits_for_a_configured_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = GoTuiRuntime(args())

    _setup_model(monkeypatch, model=None)
    monkeypatch.setattr(
        go_tui,
        "preflight_model_connection",
        lambda _model: pytest.fail("nothing to check without a model"),
    )

    await runtime.check_setup_model()

    assert runtime.model_verified is False
    assert runtime.controller.messages == []


@pytest.mark.asyncio
async def test_ensure_model_verified_reuses_the_startup_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = GoTuiRuntime(args())
    release = asyncio.Event()
    calls: list[str] = []

    async def preflight(_model: str) -> None:
        calls.append("preflight")
        await release.wait()

    _setup_model(monkeypatch)
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)
    runtime._setup_preflight = asyncio.create_task(runtime.check_setup_model())
    await asyncio.sleep(0)

    # A launch that arrives mid-check waits for it rather than racing a second
    # round trip.
    ensure = asyncio.create_task(runtime.ensure_model_verified())
    await asyncio.sleep(0)
    assert not ensure.done()
    release.set()
    await ensure

    assert calls == ["preflight"]
    assert runtime.model_verified is True


@pytest.mark.asyncio
async def test_ensure_model_verified_retries_after_a_failed_startup_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = GoTuiRuntime(args())
    outcomes = iter([TimeoutError("connection timed out"), None])
    calls: list[str] = []

    async def preflight(_model: str) -> None:
        calls.append("preflight")
        outcome = next(outcomes)
        if outcome is not None:
            raise outcome

    _setup_model(monkeypatch)
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)

    await runtime.check_setup_model()
    assert runtime.model_verified is False

    await runtime.ensure_model_verified()

    assert calls == ["preflight", "preflight"]
    assert runtime.model_verified is True


@pytest.mark.asyncio
async def test_confirmed_target_less_launch_mounts_workspace_without_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The working directory reaches the run as a workspace, never as a target."""
    runtime = GoTuiRuntime(args())
    runtime.controller.workspace_mount = str(Path.home())
    prepared: list[argparse.Namespace] = []

    _setup_model(monkeypatch)
    monkeypatch.setattr(go_tui, "persist_current", lambda: None)
    monkeypatch.setattr(
        go_tui,
        "build_targets_info",
        lambda _args, **_kw: pytest.fail("a target-less launch must not build targets"),
    )
    monkeypatch.setattr(go_tui, "prepare_run", prepared.append)
    monkeypatch.setattr(go_tui, "telemetry_start", lambda _args: None)
    monkeypatch.setattr(runtime, "init_run_state", lambda: None)
    monkeypatch.setattr(runtime, "start_scan", lambda: None)

    await runtime.start_from_setup()

    assert prepared[0].workspace_mount == str(Path.home())
    assert prepared[0].targets_info == []


@pytest.mark.asyncio
async def test_setup_preserves_prepared_cli_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime_args = args()
    runtime_args.target = ["https://example.com"]
    runtime_args.target_list = []
    runtime_args.targets_info = [
        {
            "type": "web",
            "details": {"url": "https://example.com"},
            "original": "https://example.com",
        }
    ]
    runtime = GoTuiRuntime(runtime_args)
    calls: list[str] = []

    _setup_model(monkeypatch)
    monkeypatch.setattr(go_tui, "persist_current", lambda: calls.append("persist"))
    monkeypatch.setattr(
        go_tui,
        "build_targets_info",
        lambda _args, **_kw: pytest.fail("prepared targets should not be rebuilt"),
    )
    monkeypatch.setattr(go_tui, "prepare_run", lambda _args: calls.append("prepare"))
    monkeypatch.setattr(go_tui, "telemetry_start", lambda _args: calls.append("telemetry"))
    monkeypatch.setattr(runtime, "init_run_state", lambda: calls.append("state"))
    monkeypatch.setattr(runtime, "start_scan", lambda: calls.append("scan"))

    await runtime.start_from_setup()

    assert runtime.controller.targets == ["https://example.com"]
    assert runtime.args.targets_info[0]["type"] == "web"
    assert calls == ["persist", "prepare", "telemetry", "state", "scan"]


@pytest.mark.asyncio
async def test_setup_target_change_preserves_local_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime_args = args()
    runtime_args.target = []
    runtime_args.target_list = ["targets.txt"]
    runtime_args.targets_info = [
        {
            "type": "local_code",
            "details": {"target_path": "/workspace/source"},
            "original": "/workspace/source",
        }
    ]
    runtime = GoTuiRuntime(runtime_args)
    runtime.controller.targets.append("https://example.com")

    async def preflight(_model: str) -> None:
        return None

    def build(target_args: argparse.Namespace, **_: object) -> None:
        assert target_args.target == ["/workspace/source", "https://example.com"]
        target_args.targets_info = [
            {
                "type": "web",
                "details": {"url": "https://example.com"},
                "original": "https://example.com",
            },
            {
                "type": "local_code",
                "details": {"target_path": "/workspace/source"},
                "original": "/workspace/source",
            },
        ]

    monkeypatch.setattr(
        go_tui,
        "load_settings",
        lambda: SimpleNamespace(llm=SimpleNamespace(model="openrouter/test-model")),
    )
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)
    monkeypatch.setattr(go_tui, "build_targets_info", build)
    monkeypatch.setattr(go_tui, "prepare_run", lambda _args: None)
    monkeypatch.setattr(go_tui, "telemetry_start", lambda _args: None)
    monkeypatch.setattr(runtime, "init_run_state", lambda: None)
    monkeypatch.setattr(runtime, "start_scan", lambda: None)

    await runtime.start_from_setup()

    assert runtime.args.target_list == []
    assert runtime.args.targets_info[0]["type"] == "web"
    assert runtime.args.targets_info[1]["type"] == "local_code"


@pytest.mark.asyncio
async def test_setup_same_basename_uses_combined_workspace_names_on_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    existing_repo = "https://example.com/first/app.git"
    added_repo = "https://example.com/second/app.git"
    runtime_args = args()
    runtime_args.target = []
    runtime_args.target_list = ["targets.txt"]
    runtime_args.targets_info = [
        {
            "type": "repository",
            "details": {
                "target_repo": existing_repo,
                "workspace_subdir": "app",
                "cloned_repo_path": "/clones/app",
            },
            "original": existing_repo,
        }
    ]
    runtime = GoTuiRuntime(runtime_args)
    runtime.controller.targets.append(added_repo)
    prepare_attempts = 0
    started: list[str] = []

    async def preflight(_model: str) -> None:
        return None

    def build(target_args: argparse.Namespace, **_: object) -> None:
        assert target_args.target == [existing_repo, added_repo]
        target_args.targets_info = [
            {
                "type": "repository",
                "details": {
                    "target_repo": existing_repo,
                    "workspace_subdir": "app",
                },
                "original": existing_repo,
            },
            {
                "type": "repository",
                "details": {
                    "target_repo": added_repo,
                    "workspace_subdir": "app-2",
                },
                "original": added_repo,
            },
        ]

    def prepare(candidate: argparse.Namespace) -> None:
        nonlocal prepare_attempts
        prepare_attempts += 1
        assert [target["details"]["workspace_subdir"] for target in candidate.targets_info] == [
            "app",
            "app-2",
        ]
        if prepare_attempts == 1:
            candidate.targets_info[0]["details"]["target_repo"] = "/mutated"
            candidate.targets_info[1]["details"]["workspace_subdir"] = "mutated"
            raise ValueError("retry setup")

    monkeypatch.setattr(
        go_tui,
        "load_settings",
        lambda: SimpleNamespace(llm=SimpleNamespace(model="openrouter/test-model")),
    )
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)
    monkeypatch.setattr(go_tui, "build_targets_info", build)
    monkeypatch.setattr(go_tui, "prepare_run", prepare)
    monkeypatch.setattr(go_tui, "telemetry_start", lambda _args: None)
    monkeypatch.setattr(runtime, "init_run_state", lambda: started.append("state"))
    monkeypatch.setattr(runtime, "start_scan", lambda: started.append("scan"))

    with pytest.raises(ValueError, match="retry setup"):
        await runtime.start_from_setup()

    assert runtime.args.targets_info[0]["details"] == {
        "target_repo": existing_repo,
        "workspace_subdir": "app",
        "cloned_repo_path": "/clones/app",
    }
    assert started == []

    await runtime.start_from_setup()

    assert prepare_attempts == 2
    assert runtime.args.target_list == []
    assert [target["details"]["workspace_subdir"] for target in runtime.args.targets_info] == [
        "app",
        "app-2",
    ]
    assert runtime.args.targets_info[0]["details"]["target_repo"] == existing_repo
    assert started == ["state", "scan"]


@pytest.mark.asyncio
async def test_setup_target_rebuild_restores_all_target_fields_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime_args = args()
    runtime_args.target = None
    runtime_args.target_list = ["targets.txt"]
    runtime_args.targets_info = [
        {
            "type": "local_code",
            "details": {"target_path": "/workspace/source"},
            "original": "/workspace/source",
        }
    ]
    original_targets_info = json.loads(json.dumps(runtime_args.targets_info))
    runtime = GoTuiRuntime(runtime_args)
    runtime.controller.targets.append("https://example.com")

    async def preflight(_model: str) -> None:
        return None

    def fail_rebuild(target_args: argparse.Namespace, **_: object) -> None:
        target_args.target = ["mutated"]
        target_args.target_list = ["mutated.txt"]
        target_args.targets_info = [{"original": "partial"}]
        raise ValueError("bad target")

    monkeypatch.setattr(
        go_tui,
        "load_settings",
        lambda: SimpleNamespace(llm=SimpleNamespace(model="openrouter/test-model")),
    )
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)
    monkeypatch.setattr(go_tui, "build_targets_info", fail_rebuild)

    with pytest.raises(ValueError, match="bad target"):
        await runtime.start_from_setup()

    assert runtime.args.target is None
    assert runtime.args.target_list == ["targets.txt"]
    assert runtime.args.targets_info == original_targets_info


@pytest.mark.asyncio
async def test_setup_rebuild_canonicalizes_relative_local_target(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    monkeypatch.chdir(tmp_path)
    runtime_args = args()
    runtime_args.target = []
    runtime_args.target_list = []
    runtime = GoTuiRuntime(runtime_args)
    runtime.controller.targets = ["source"]
    prepared = False

    async def preflight(_model: str) -> None:
        return None

    def prepare(candidate: argparse.Namespace) -> None:
        nonlocal prepared
        prepared = True
        assert len(candidate.targets_info) == 1
        assert candidate.targets_info[0]["details"]["target_path"] == str(source.resolve())

    monkeypatch.setattr(
        go_tui,
        "load_settings",
        lambda: SimpleNamespace(llm=SimpleNamespace(model="openrouter/test-model")),
    )
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)
    monkeypatch.setattr(go_tui, "prepare_run", prepare)
    monkeypatch.setattr(go_tui, "telemetry_start", lambda _args: None)
    monkeypatch.setattr(runtime, "init_run_state", lambda: None)
    monkeypatch.setattr(runtime, "start_scan", lambda: None)

    await runtime.start_from_setup()

    assert prepared is True
    assert runtime.args.targets_info[0]["original"] == str(source.resolve())


@pytest.mark.asyncio
@pytest.mark.asyncio
async def test_setup_prepare_system_exit_is_recoverable_and_transactional(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime_args = args()
    runtime_args.instruction = "CLI instruction"
    runtime_args.scan_mode = "deep"
    runtime_args.target = ["https://example.com"]
    runtime_args.target_list = []
    runtime_args.targets_info = [
        {
            "type": "web",
            "details": {"url": "https://example.com"},
            "original": "https://example.com",
        }
    ]
    original_args = json.loads(json.dumps(vars(runtime_args)))
    runtime = GoTuiRuntime(runtime_args)
    runtime.controller.scan_mode = "quick"
    runtime.controller.instruction = ""
    telemetry_started = False

    async def preflight(_model: str) -> None:
        return None

    def fail_prepare(candidate: argparse.Namespace) -> None:
        assert candidate is not runtime.args
        candidate.run_name = "mutated-run"
        candidate.targets_info[0]["details"]["url"] = "https://mutated.example"
        raise ValueError("invalid diff scope")

    def telemetry(_candidate: argparse.Namespace) -> None:
        nonlocal telemetry_started
        telemetry_started = True

    monkeypatch.setattr(
        go_tui,
        "load_settings",
        lambda: SimpleNamespace(llm=SimpleNamespace(model="openrouter/test-model")),
    )
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)
    monkeypatch.setattr(go_tui, "prepare_run", fail_prepare)
    monkeypatch.setattr(go_tui, "telemetry_start", telemetry)

    with pytest.raises(ValueError, match="invalid diff scope"):
        await runtime.start_from_setup()

    assert vars(runtime.args) == original_args
    assert telemetry_started is False
    assert runtime.scan_task is None


@pytest.mark.asyncio
async def test_scan_passes_max_turns_and_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    runtime_args = args()
    runtime_args.max_turns = 37
    runtime_args.max_budget_usd = 4.25
    runtime = GoTuiRuntime(runtime_args)
    runtime.scan_config = {"run_name": "test-run"}
    captured: dict[str, Any] = {}

    async def run_scan(**kwargs: Any) -> None:
        captured.update(kwargs)
        coordinator = kwargs["coordinator"]
        await coordinator.register("root", "Root", parent_id=None)
        await coordinator.set_status("root", "stopped")

    monkeypatch.setattr(
        go_tui,
        "load_settings",
        lambda: SimpleNamespace(runtime=SimpleNamespace(image="test-image")),
    )
    monkeypatch.setattr(go_tui, "run_strix_scan", run_scan)

    await runtime._run_scan()

    assert captured["max_turns"] == 37
    assert captured["max_budget_usd"] == 4.25
    assert runtime.controller.scan_state == "stopped"


@pytest.mark.asyncio
async def test_quitting_twice_lets_the_sandbox_teardown_finish(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ctrl+Q quits twice: the app.quit command and run()'s finally."""
    runtime = GoTuiRuntime(args())
    runtime.scan_config = {"run_name": "test-run"}
    torn_down: list[str] = []
    scanning = asyncio.Event()
    tearing_down = asyncio.Event()
    docker_replied = asyncio.Event()

    async def run_scan(**kwargs: Any) -> None:
        try:
            scanning.set()
            await asyncio.sleep(3600)
        finally:
            # session_manager.cleanup() waits on the docker daemon here
            tearing_down.set()
            await docker_replied.wait()
            torn_down.append(kwargs["scan_id"])

    monkeypatch.setattr(
        go_tui,
        "load_settings",
        lambda: SimpleNamespace(runtime=SimpleNamespace(image="test-image")),
    )
    monkeypatch.setattr(go_tui, "run_strix_scan", run_scan)
    monkeypatch.setattr(go_tui, "read_workspace_files", lambda _value: [])

    runtime.start_scan()
    await scanning.wait()

    command_quit = asyncio.create_task(runtime.quit())
    await tearing_down.wait()
    final_quit = asyncio.create_task(runtime.quit())
    for _ in range(3):
        await asyncio.sleep(0)
    docker_replied.set()
    await asyncio.gather(command_quit, final_quit)

    assert torn_down == ["test-run"], "the sandbox container was left running"


@pytest.mark.asyncio
async def test_setup_preflight_failure_does_not_start_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = GoTuiRuntime(args())
    runtime.controller.targets = ["https://example.com"]
    started = False

    async def preflight(_model: str) -> None:
        raise ValueError("401 Unauthorized")

    def mark_started(*_args: Any) -> None:
        nonlocal started
        started = True

    _setup_model(monkeypatch)
    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)
    monkeypatch.setattr(go_tui, "persist_current", mark_started)
    monkeypatch.setattr(go_tui, "build_targets_info", mark_started)
    monkeypatch.setattr(runtime, "init_run_state", mark_started)
    monkeypatch.setattr(runtime, "start_scan", mark_started)

    with pytest.raises(RuntimeError, match="Model connection failed: 401 Unauthorized"):
        await runtime.ensure_model_verified()

    assert runtime.model_verified is False
    assert started is False
    assert runtime.scan_task is None


@pytest.mark.asyncio
async def test_agent_state_sync_uses_latest_graph_snapshot_shape() -> None:
    runtime = GoTuiRuntime(args())
    await runtime.coordinator.register("root", "Strix", parent_id=None)
    await runtime.coordinator.register("child", "Recon", parent_id="root")
    await runtime.coordinator.set_status("child", "failed", error="provider rejected request")

    await runtime._sync_agent_state()

    assert runtime.live_view.agents["root"]["name"] == "Strix"
    child = runtime.live_view.agents["child"]
    assert child["name"] == "Recon"
    assert child["parent_id"] == "root"
    assert child["status"] == "failed"
    assert child["error_message"] == "provider rejected request"


@pytest.mark.asyncio
async def test_model_assignment_reaches_live_agents_before_any_usage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    levels = ["provider/small", "provider/small", "provider/main"]
    monkeypatch.setattr(
        go_tui, "load_settings", lambda: SimpleNamespace(llm=SimpleNamespace(effort_models=levels))
    )
    runtime = GoTuiRuntime(args())
    await runtime.coordinator.register("root", "Strix", parent_id=None)
    await runtime.coordinator.attach_runtime("root", model="provider/main")
    await runtime.coordinator.register("child", "Child", "root", model="provider/small", effort=2)
    await runtime._sync_agent_state()

    await runtime.coordinator.attach_runtime("child", model="provider/small")
    assert await runtime._sync_agent_state()
    agents = runtime.controller.collection("agents")
    assert {a["id"]: (a["model"], a["effort_fraction"]) for a in agents} == {
        "root": ("provider/main", ""),
        "child": ("provider/small", "2/3"),
    }
    assert not await runtime._sync_agent_state()


@pytest.mark.asyncio
async def test_tool_output_carries_the_status_it_parked_the_agent_in() -> None:
    runtime = GoTuiRuntime(args())
    await runtime.coordinator.register("root", "Strix", parent_id=None)
    await runtime._sync_agent_state()
    notified: list[str] = []
    runtime.controller._on_change = lambda: notified.append(
        runtime.live_view.agents["root"]["status"]
    )

    await runtime.coordinator.park_waiting("root", wait_kind="agents")
    output = SimpleNamespace(
        type="tool_call_output_item",
        raw_item={"call_id": "call-1", "type": "function_call_output"},
        output=json.dumps({"success": True, "wait_outcome": "waiting"}),
    )
    runtime.capture_event("root", SimpleNamespace(type="run_item_stream_event", item=output))
    await asyncio.gather(*runtime._output_syncs)

    assert notified == ["waiting"]


@pytest.mark.asyncio
async def test_agent_state_sync_projects_completed_report() -> None:
    runtime = GoTuiRuntime(args())
    runtime.report_state = cast("Any", SimpleNamespace(run_record={"status": "completed"}))
    await runtime.coordinator.register("root", "Strix", parent_id=None)
    await runtime.coordinator.set_status("root", "completed")

    await runtime._sync_agent_state()

    assert runtime.controller.scan_state == "completed"


@pytest.mark.asyncio
async def test_agent_state_sync_does_not_mask_root_failure_with_completed_report() -> None:
    runtime = GoTuiRuntime(args())
    runtime.report_state = cast("Any", SimpleNamespace(run_record={"status": "completed"}))
    await runtime.coordinator.register("root", "Strix", parent_id=None)
    await runtime.coordinator.set_status("root", "failed", error="finalization failed")

    await runtime._sync_agent_state()

    assert runtime.controller.scan_state == "failed"
    assert runtime.controller.error == "finalization failed"


@pytest.mark.asyncio
async def test_agent_state_sync_clears_root_failure_after_user_resume() -> None:
    runtime = GoTuiRuntime(args())
    await runtime.coordinator.register("root", "Strix", parent_id=None)
    await runtime.coordinator.set_status("root", "failed", error="provider rejected request")

    await runtime._sync_agent_state()
    assert runtime.controller.scan_state == "failed"
    assert runtime.live_view.agents["root"]["error_message"] == "provider rejected request"

    await runtime.coordinator.send("root", {"from": "user", "content": "try again"})
    await runtime._sync_agent_state()

    assert runtime.controller.scan_state == "running"
    assert runtime.controller.error is None
    root = runtime.live_view.agents["root"]
    assert root["status"] == "waiting"
    assert "error_message" not in root


@pytest.mark.asyncio
async def test_agent_state_sync_does_not_reopen_stopped_scan_with_active_root() -> None:
    runtime = GoTuiRuntime(args())
    runtime.controller.scan_state = "stopped"
    await runtime.coordinator.register("root", "Strix", parent_id=None)

    await runtime._sync_agent_state()

    assert runtime.controller.scan_state == "stopped"


def _direct_launch_args() -> argparse.Namespace:
    launch_args = args()
    launch_args.needs_setup = False
    return launch_args


@pytest.mark.asyncio
async def test_direct_launch_starts_the_prepared_scan_without_a_model_round_trip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = GoTuiRuntime(_direct_launch_args())
    order: list[str] = []

    async def preflight(_model: str) -> None:
        order.append("preflight")

    monkeypatch.setattr(go_tui, "preflight_model_connection", preflight)
    monkeypatch.setattr(go_tui, "persist_current", lambda: order.append("persist"))
    monkeypatch.setattr(go_tui, "prepare_run", lambda _args: order.append("prepare"))
    monkeypatch.setattr(go_tui, "telemetry_start", lambda _args: order.append("telemetry"))
    monkeypatch.setattr(runtime, "init_run_state", lambda: order.append("state"))
    monkeypatch.setattr(runtime, "start_scan", lambda: order.append("scan"))

    assert runtime._start_preparation() is None

    assert order == ["scan"]
    assert runtime.controller.setup_mode is False
    assert runtime.controller.scan_state == "running"


def test_sync_fingerprint_tracks_report_revisions(tmp_path: Path) -> None:
    runtime = GoTuiRuntime(args())
    runtime.report_state = ReportState(run_name="test-run")
    runtime.report_state.vulnerability_reports = [{"id": "vuln-0001", "title": "Old title"}]
    runtime.report_state.get_run_dir = lambda: tmp_path  # type: ignore[method-assign]

    report = runtime.report_state.vulnerability_reports[0]
    timestamp = "2026-09-09 10:00:00 UTC"

    before = runtime._runtime_sync_fingerprint()
    report.update(
        {
            "title": "New title",
            "updated_at": timestamp,
            "update_history": [{"timestamp": timestamp, "fields": ["title"]}],
        }
    )
    first_revision = runtime._runtime_sync_fingerprint()
    assert first_revision != before

    report["title"] = "Newer title"
    report["update_history"].append({"timestamp": timestamp, "fields": ["title"]})

    assert runtime._runtime_sync_fingerprint() != first_revision
