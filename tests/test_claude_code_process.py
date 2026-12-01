"""ClaudeCodeProcess against the fake stream-json CLI (tests/fixtures/fake_claude.py)."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from strix.llm.claude_code import (
    ClaudeCodeControlError,
    ClaudeCodeProcess,
    ClaudeCodeProcessError,
    ClaudeCodeProtocolError,
    ClaudeCodeResumeUnavailableError,
)
from strix.llm.claude_code.process import live_worker_pids
from strix.llm.claude_code.protocol import (
    AssistantMessage,
    ControlRequest,
    RateLimitEvent,
    ResultMessage,
    StreamEvent,
    SystemInit,
    SystemMessage,
    UnknownMessage,
    UserMessage,
    hook_matcher,
    parse_line,
    parse_message,
)


FAKE = Path(__file__).parent / "fixtures" / "fake_claude.py"
SESSION = "00000000-0000-4000-8000-000000000001"
MODEL = "claude-haiku-4-5-20251001"


def _proc(tmp_path: Path, steps: list[Any], **kwargs: Any) -> ClaudeCodeProcess:
    env = dict(os.environ)
    env["FAKE_CLAUDE_SCENARIO"] = json.dumps({"steps": steps})
    env["FAKE_CLAUDE_RECORD"] = str(tmp_path / "record.json")
    extra = kwargs.pop("argv", [])
    return ClaudeCodeProcess([sys.executable, str(FAKE), *extra], env=env, cwd=tmp_path, **kwargs)


async def _until(proc: ClaudeCodeProcess, kind: type[Any]) -> Any:
    while True:
        message = await asyncio.wait_for(proc.receive(), 10)
        if isinstance(message, kind):
            return message


async def _turn(proc: ClaudeCodeProcess) -> list[Any]:
    return [m async for m in proc.receive_turn()]


# --------------------------------------------------------------------------- handshake


async def test_handshake_tool_call_and_hook(tmp_path: Path) -> None:
    hooks = {"PostToolUse": [hook_matcher("mcp__strix__finish_scan", ["fin"])]}
    tools_call = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "exec_command",
            "arguments": {"cmd": "id"},
            "_meta": {"claudecode/toolUseId": "toolu_1"},
        },
    }
    steps = [
        {
            "op": "expect",
            "type": "control_request",
            "subtype": "initialize",
            "match": {"request": {"hooks": {"PostToolUse": hooks["PostToolUse"]}}},
            "respond": {"commands": []},
        },
        {
            "op": "expect",
            "type": "user",
            "match": {"message": {"role": "user", "content": [{"type": "text", "text": "go"}]}},
        },
        {"op": "init"},
        {
            "op": "emit",
            "message": {
                "type": "stream_event",
                "event": {
                    "type": "content_block_delta",
                    "delta": {"type": "text_delta", "text": "hi"},
                },
                "parent_tool_use_id": None,
                "session_id": "$SESSION",
            },
        },
        {
            "op": "assistant",
            "content": [{"type": "tool_use", "id": "toolu_1", "name": "mcp__strix__exec_command"}],
        },
        {
            "op": "control",
            "requests": [
                {
                    "subtype": "mcp_message",
                    "server_name": "strix",
                    "message": tools_call,
                    "expect": {"subtype": "success", "response": {"mcp_response": {"id": 2}}},
                },
                {
                    "subtype": "hook_callback",
                    "callback_id": "fin",
                    "tool_use_id": "toolu_1",
                    "input": {"hook_event_name": "PostToolUse"},
                    "expect": {"subtype": "success", "response": {"continue": False}},
                },
            ],
        },
        {
            "op": "emit",
            "message": {
                "type": "rate_limit_event",
                "rate_limit_info": {
                    "status": "allowed_warning",
                    "rateLimitType": "five_hour",
                    "utilization": 0.93,
                    "resetsAt": 1796143800,
                },
            },
        },
        {"op": "result", "stop_reason": "tool_use"},
    ]
    mcp_calls: list[tuple[str, dict[str, Any]]] = []
    hook_calls: list[tuple[str, dict[str, Any], str | None]] = []

    async def on_mcp(server: str, message: dict[str, Any]) -> dict[str, Any]:
        mcp_calls.append((server, message))
        return {"jsonrpc": "2.0", "id": message["id"], "result": {"content": []}}

    async def on_hook(
        callback_id: str, hook_input: dict[str, Any], tool_use_id: str | None
    ) -> dict[str, Any]:
        hook_calls.append((callback_id, hook_input, tool_use_id))
        return {"continue": False}

    proc = _proc(tmp_path, steps, expected_model=MODEL, expected_session_id=SESSION)
    proc.mcp_handler = on_mcp
    proc.hook_handler = on_hook
    await proc.start()
    assert proc.pid in live_worker_pids()
    assert await proc.initialize(hooks) == {"commands": []}
    await proc.send_user("go")
    messages = await asyncio.wait_for(_turn(proc), 10)

    kinds = [type(m) for m in messages]
    assert kinds == [
        SystemInit,
        StreamEvent,
        AssistantMessage,
        SystemMessage,
        RateLimitEvent,
        ResultMessage,
    ]
    init, delta, assistant, report, rate, result = messages
    assert isinstance(init, SystemInit)
    assert proc.init is init
    assert proc.session_id == SESSION
    assert proc.cli_version == "2.1.331"
    assert init.tools == ["mcp__strix__exec_command", "mcp__strix__finish_scan"]
    assert delta.text_delta == "hi"
    assert assistant.tool_uses[0]["id"] == "toolu_1"
    assert report.subtype == "fake_report"
    assert rate.info.warning
    assert not rate.info.rejected
    assert rate.info.resets_at == 1796143800
    assert result.ok
    assert result.stop_reason == "tool_use"
    assert mcp_calls == [("strix", tools_call)]
    assert hook_calls == [("fin", {"hook_event_name": "PostToolUse"}, "toolu_1")]

    assert await proc.close() == 0
    assert proc.pid not in live_worker_pids()


async def test_init_model_mismatch_is_protocol_error(tmp_path: Path) -> None:
    proc = _proc(tmp_path, [{"op": "init"}], expected_model="claude-opus-5-5")
    await proc.start()
    try:
        with pytest.raises(ClaudeCodeProtocolError, match="claude-opus-5-5") as info:
            await asyncio.wait_for(proc.receive(), 10)
        assert info.value.cli_version == "2.1.331"
        assert proc.init is None
    finally:
        await proc.close()


async def test_init_session_mismatch_is_resume_unavailable(tmp_path: Path) -> None:
    proc = _proc(
        tmp_path, [{"op": "init"}], expected_session_id="11111111-2222-4333-8444-555555555555"
    )
    await proc.start()
    try:
        with pytest.raises(ClaudeCodeResumeUnavailableError):
            await asyncio.wait_for(proc.receive(), 10)
    finally:
        await proc.close()


async def test_argv_env_cwd_and_process_group(tmp_path: Path) -> None:
    argv = ["-p", "--input-format", "stream-json", "--tools", "", "--mcp-config", '{"a": 1}']
    proc = _proc(tmp_path, [], argv=argv)
    assert proc.env is not None
    proc.env["CLAUDE_CODE_TMPDIR"] = str(tmp_path)
    await proc.start()
    try:
        record = tmp_path / "record.json"
        deadline = time.monotonic() + 10
        while not record.exists() and time.monotonic() < deadline:
            await asyncio.sleep(0.02)
        data = json.loads(record.read_text())
    finally:
        await proc.close()
    assert data["argv"] == argv  # passed through verbatim, empty string included
    assert Path(data["cwd"]).resolve() == tmp_path.resolve()
    assert data["env"]["CLAUDE_CODE_TMPDIR"] == str(tmp_path)
    assert data["pgid"] == proc.pid  # start_new_session: leader of its own group


# --------------------------------------------------------------------------- control channel


async def test_concurrent_inbound_control_requests_answer_out_of_order(tmp_path: Path) -> None:
    def call(call_id: int) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": call_id, "method": "tools/call", "params": {"name": "t"}}

    steps = [
        {
            "op": "control",
            "requests": [
                {
                    "subtype": "mcp_message",
                    "server_name": "strix",
                    "message": call(1),
                    "expect": {"response": {"mcp_response": {"id": 1, "result": {"slow": True}}}},
                },
                {
                    "subtype": "mcp_message",
                    "server_name": "strix",
                    "message": call(2),
                    "expect": {"response": {"mcp_response": {"id": 2, "result": {"slow": False}}}},
                },
                {
                    "subtype": "mcp_message",
                    "server_name": "strix",
                    "message": {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    "expect": {"subtype": "success", "response": {"mcp_response": None}},
                },
            ],
        },
    ]
    in_flight = 0
    peak = 0

    async def on_mcp(_server: str, message: dict[str, Any]) -> dict[str, Any] | None:
        nonlocal in_flight, peak
        if "id" not in message:
            return None
        in_flight += 1
        peak = max(peak, in_flight)
        slow = message["id"] == 1
        await asyncio.sleep(0.4 if slow else 0.05)
        in_flight -= 1
        return {"jsonrpc": "2.0", "id": message["id"], "result": {"slow": slow}}

    proc = _proc(tmp_path, steps, mcp_handler=on_mcp)
    await proc.start()
    try:
        report = await _until(proc, SystemMessage)
    finally:
        await proc.close()
    assert report.raw["order"][-1] == "cli_0"  # the slow call answered last
    assert peak == 2


async def test_concurrent_outbound_requests_correlate(tmp_path: Path) -> None:
    steps = [{"op": "reply_controls", "count": 2, "reverse": True}]
    proc = _proc(tmp_path, steps)
    await proc.start()
    try:
        first, second = await asyncio.wait_for(
            asyncio.gather(proc.request("get_context_usage"), proc.request("mcp_status")), 10
        )
    finally:
        await proc.close()
    assert first == {"echo": "get_context_usage"}
    assert second == {"echo": "mcp_status"}


async def test_control_error_response_raises(tmp_path: Path) -> None:
    steps = [{"op": "expect", "type": "control_request", "subtype": "initialize", "error": "nope"}]
    proc = _proc(tmp_path, steps)
    await proc.start()
    try:
        with pytest.raises(ClaudeCodeControlError, match="nope"):
            await proc.initialize(timeout=10)
    finally:
        await proc.close()


async def test_handler_failure_and_missing_handlers_reply_with_errors(tmp_path: Path) -> None:
    steps = [
        {
            "op": "control",
            "requests": [
                {
                    "subtype": "mcp_message",
                    "server_name": "strix",
                    "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    "expect": {"subtype": "error", "error": "RuntimeError: bridge broke"},
                },
                {
                    "subtype": "hook_callback",
                    "callback_id": "x",
                    "input": {},
                    "expect": {"subtype": "error"},
                },
                {"subtype": "can_use_tool", "tool_name": "Bash", "expect": {"subtype": "error"}},
            ],
        },
    ]

    async def broken(_server: str, _message: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("bridge broke")

    proc = _proc(tmp_path, steps, mcp_handler=broken)
    await proc.start()
    try:
        report = await _until(proc, SystemMessage)
    finally:
        await proc.close()
    assert len(report.raw["order"]) == 3


async def test_generic_control_handler(tmp_path: Path) -> None:
    steps = [
        {
            "op": "control",
            "requests": [
                {
                    "subtype": "can_use_tool",
                    "tool_name": "Bash",
                    "expect": {"subtype": "success", "response": {"behavior": "deny"}},
                }
            ],
        }
    ]
    seen: list[ControlRequest] = []

    async def deny(request: ControlRequest) -> dict[str, Any]:
        seen.append(request)
        return {"behavior": "deny", "message": "not allowed"}

    proc = _proc(tmp_path, steps, control_handler=deny)
    await proc.start()
    try:
        await _until(proc, SystemMessage)
    finally:
        await proc.close()
    assert seen[0].subtype == "can_use_tool"
    assert seen[0].request["tool_name"] == "Bash"


async def test_cancel_inbound_sends_error_reply(tmp_path: Path) -> None:
    steps = [
        {
            "op": "control",
            "requests": [
                {
                    "subtype": "mcp_message",
                    "server_name": "strix",
                    "message": {"jsonrpc": "2.0", "id": 7, "method": "tools/call"},
                    "expect": {"subtype": "error", "error": "cancelled by Strix"},
                }
            ],
        }
    ]
    started = asyncio.Event()

    async def blocking(_server: str, _message: dict[str, Any]) -> dict[str, Any]:
        started.set()
        await asyncio.sleep(60)
        return {}

    proc = _proc(tmp_path, steps, mcp_handler=blocking)
    await proc.start()
    try:
        await asyncio.wait_for(started.wait(), 10)
        assert proc.cancel_inbound() == 1
        await _until(proc, SystemMessage)
    finally:
        await proc.close()


async def test_control_cancel_request_withdraws_handler(tmp_path: Path) -> None:
    steps = [
        {
            "op": "emit",
            "message": {
                "type": "control_request",
                "request_id": "cli_w",
                "request": {
                    "subtype": "hook_callback",
                    "callback_id": "slow",
                    "input": {},
                },
            },
        },
        {"op": "sleep", "seconds": 0.3},
        {"op": "emit", "message": {"type": "control_cancel_request", "request_id": "cli_w"}},
        {"op": "result"},
    ]
    cancelled = asyncio.Event()

    async def slow_hook(_cid: str, _input: dict[str, Any], _tool: str | None) -> dict[str, Any]:
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return {}

    proc = _proc(tmp_path, steps, hook_handler=slow_hook)
    await proc.start()
    try:
        await _until(proc, ResultMessage)
        await asyncio.wait_for(cancelled.wait(), 10)
    finally:
        await proc.close()


# --------------------------------------------------------------------------- interrupt


async def test_interrupt_round_trip_keeps_session_usable(tmp_path: Path) -> None:
    steps = [
        {"op": "expect", "type": "user"},
        {"op": "init"},
        {"op": "assistant", "content": [{"type": "text", "text": "working..."}]},
        {"op": "wait_interrupt"},
        {"op": "expect", "type": "user", "match": {"message": {"content": [{"text": "again"}]}}},
        {"op": "init"},
        {"op": "result", "result": "second"},
    ]
    proc = _proc(tmp_path, steps)
    await proc.start()
    try:
        await proc.send_user("first")
        await _until(proc, AssistantMessage)
        assert await asyncio.wait_for(proc.interrupt(), 10) == {"still_queued": []}
        rest = await asyncio.wait_for(_turn(proc), 10)
        assert isinstance(rest[0], UserMessage)
        assert rest[0].content == [{"type": "text", "text": "[Request interrupted by user]"}]
        interrupted = rest[-1]
        assert isinstance(interrupted, ResultMessage)
        assert interrupted.stop_reason is None

        await proc.send_user("again")
        second = await asyncio.wait_for(_turn(proc), 10)
        assert isinstance(second[-1], ResultMessage)
        assert second[-1].result == "second"
    finally:
        assert await proc.close() == 0


# --------------------------------------------------------------------------- failures


async def test_eof_without_result_raises_process_error(tmp_path: Path) -> None:
    steps = [{"op": "init"}, {"op": "exit", "code": 2, "stderr": "boom: model overloaded\n"}]
    proc = _proc(tmp_path, steps)
    await proc.start()
    try:
        with pytest.raises(ClaudeCodeProcessError) as info:
            await asyncio.wait_for(_turn(proc), 10)
        assert info.value.returncode == 2
        assert "boom: model overloaded" in info.value.stderr_tail
        # The error is sticky, and pending requests fail with it instead of hanging.
        with pytest.raises(ClaudeCodeProcessError):
            await proc.receive()
        with pytest.raises(ClaudeCodeProcessError):
            await proc.request("interrupt", timeout=5)
    finally:
        await proc.close()


async def test_pending_request_fails_when_process_dies(tmp_path: Path) -> None:
    steps = [
        {"op": "expect", "type": "control_request", "respond": None},
        {"op": "exit", "code": 1},
    ]
    proc = _proc(tmp_path, steps)
    await proc.start()
    try:
        with pytest.raises(ClaudeCodeProcessError):
            await proc.initialize(timeout=10)
    finally:
        await proc.close()


async def test_malformed_line_is_protocol_error(tmp_path: Path) -> None:
    steps = [{"op": "init"}, {"op": "raw", "text": "Error: not json at all"}, {"op": "result"}]
    proc = _proc(tmp_path, steps)
    await proc.start()
    try:
        assert isinstance(await asyncio.wait_for(proc.receive(), 10), SystemInit)
        with pytest.raises(ClaudeCodeProtocolError, match="unparseable") as info:
            await asyncio.wait_for(proc.receive(), 10)
        assert info.value.cli_version == "2.1.331"
    finally:
        await proc.close()


async def test_32_mib_line(tmp_path: Path) -> None:
    size = 32 * 1024 * 1024
    proc = _proc(tmp_path, [{"op": "big", "bytes": size}, {"op": "result"}])
    await proc.start()
    try:
        message = await asyncio.wait_for(proc.receive(), 60)
        assert isinstance(message, AssistantMessage)
        assert len(message.text) == size
        assert isinstance(await asyncio.wait_for(proc.receive(), 10), ResultMessage)
    finally:
        await proc.close()


async def test_line_over_limit_is_protocol_error(tmp_path: Path) -> None:
    proc = _proc(tmp_path, [{"op": "big", "bytes": 2 * 1024 * 1024}], stream_limit=1024 * 1024)
    await proc.start()
    try:
        with pytest.raises(ClaudeCodeProtocolError, match="exceeds"):
            await asyncio.wait_for(proc.receive(), 30)
    finally:
        await proc.close(grace=0.5, term_grace=0.5)


async def test_missing_binary_is_process_error(tmp_path: Path) -> None:
    proc = ClaudeCodeProcess([str(tmp_path / "no-such-claude")], cwd=tmp_path)
    with pytest.raises(ClaudeCodeProcessError, match="could not start"):
        await proc.start()


# --------------------------------------------------------------------------- shutdown


def _gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


async def _wait_gone(pid: int, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _gone(pid):
            return True
        await asyncio.sleep(0.05)
    return False


def _assert_reaped(pid: int) -> None:
    # asyncio already reaped the worker: no zombie is left for anyone to wait on.
    with pytest.raises(ChildProcessError):
        os.waitpid(pid, os.WNOHANG)


async def test_close_is_graceful_when_cli_exits_on_eof(tmp_path: Path) -> None:
    proc = _proc(tmp_path, [{"op": "init"}])
    await proc.start()
    await _until(proc, SystemInit)
    started = time.monotonic()
    assert await proc.close(grace=5) == 0
    assert time.monotonic() - started < 3
    assert proc.pid is not None
    _assert_reaped(proc.pid)
    assert await proc.close() == 0  # idempotent


async def test_close_escalates_to_sigterm(tmp_path: Path) -> None:
    proc = _proc(tmp_path, [{"op": "init"}, {"op": "hang"}])
    await proc.start()
    await _until(proc, SystemInit)
    assert await proc.close(grace=0.3, term_grace=5) == -signal.SIGTERM
    assert proc.pid is not None
    _assert_reaped(proc.pid)


async def test_close_escalates_to_sigkill_and_leaves_no_child(tmp_path: Path) -> None:
    steps = [{"op": "ignore_sigterm"}, {"op": "spawn_child"}, {"op": "hang"}]
    proc = _proc(tmp_path, steps)
    await proc.start()
    report = await _until(proc, SystemMessage)
    child = int(report.raw["pid"])
    assert not _gone(child)
    started = time.monotonic()
    assert await proc.close(grace=0.3, term_grace=0.3) == -signal.SIGKILL
    assert time.monotonic() - started < 5
    assert proc.pid is not None
    _assert_reaped(proc.pid)
    assert await _wait_gone(child), "grandchild survived the process-group kill"
    assert proc.pid not in live_worker_pids()


async def test_close_with_interrupt_first(tmp_path: Path) -> None:
    steps = [
        {"op": "expect", "type": "user"},
        {"op": "init"},
        {"op": "wait_interrupt"},
    ]
    proc = _proc(tmp_path, steps)
    await proc.start()
    await proc.send_user("x")
    await _until(proc, SystemInit)
    assert await proc.close(interrupt=True, grace=5) == 0


# --------------------------------------------------------------------------- parsing


def test_parse_result_fields() -> None:
    line = json.dumps(
        {
            "type": "result",
            "subtype": "error_during_execution",
            "is_error": True,
            "stop_reason": "refusal",
            "api_error_status": 529,
            "total_cost_usd": 0.25,
            "num_turns": 3,
            "usage": {"input_tokens": 1},
            "modelUsage": {"m": {"costUSD": 0.25}},
            "errors": ["overloaded"],
            "terminal_reason": "error",
        }
    )
    result = parse_line(line)
    assert isinstance(result, ResultMessage)
    assert not result.ok
    assert result.api_error_status == 529
    assert result.total_cost_usd == 0.25
    assert result.model_usage == {"m": {"costUSD": 0.25}}
    assert result.errors == ["overloaded"]


def test_parse_unknown_and_invalid() -> None:
    unknown = parse_message({"type": "brand_new_thing", "x": 1})
    assert isinstance(unknown, UnknownMessage)
    assert unknown.raw["x"] == 1
    with pytest.raises(ClaudeCodeProtocolError):
        parse_message([1, 2])
    with pytest.raises(ClaudeCodeProtocolError):
        parse_message({"type": "system", "subtype": "init"})
    with pytest.raises(ClaudeCodeProtocolError):
        parse_message({"type": "control_request", "request": {"subtype": "interrupt"}})
    compact = parse_message(
        {"type": "system", "subtype": "compact_boundary", "compact_metadata": {}}
    )
    assert isinstance(compact, SystemMessage)
    assert compact.subtype == "compact_boundary"


def test_parse_rate_limit_rejected() -> None:
    event = parse_message(
        {
            "type": "rate_limit_event",
            "rate_limit_info": {"status": "rejected", "rateLimitType": "seven_day"},
        }
    )
    assert isinstance(event, RateLimitEvent)
    assert event.info.rejected
    assert event.info.rate_limit_type == "seven_day"
    assert event.info.utilization is None
