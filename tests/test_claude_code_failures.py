"""Failure-mode matrix tests for the Claude Code engine (design §7, §6.3, WP7)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from agents import RunConfig
from agents.tool import FunctionTool

from strix.config.settings import Settings
from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.core.engine import ENGINE_KEY
from strix.core.execution import run_agent_loop, spawn_child_agent
from strix.llm import request_log
from strix.llm.claude_code.engine import POST_TOOL_USE_CALLBACK, AgentWorker, ClaudeCodeEngine
from strix.llm.claude_code.errors import (
    ClaudeCodeAuthError,
    ClaudeCodeProcessError,
    ClaudeCodeProtocolError,
    ClaudeCodeRateLimitError,
)
from strix.llm.claude_code.process import live_worker_pids
from strix.llm.claude_code.protocol import SystemMessage
from strix.llm.claude_code.usage import UsageMeter
from strix.report.state import ReportState, set_global_report_state


if TYPE_CHECKING:
    from collections.abc import Iterator


FAKE = Path(__file__).parent / "fixtures" / "fake_claude.py"
START = [{"op": "expect", "type": "control_request", "subtype": "initialize"}]


@pytest.fixture(autouse=True)
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="cc-wp7-test")
    set_global_report_state(state)
    # Zero retry backoff so transient-retry tests run in milliseconds.
    monkeypatch.setattr(execution, "_transient_model_retry_delay", lambda _attempt: 0.0)
    yield state
    set_global_report_state(None)


def _tool(name: str, fn: Any) -> FunctionTool:
    return FunctionTool(
        name=name,
        description=name,
        params_json_schema={"type": "object", "properties": {}, "additionalProperties": True},
        on_invoke_tool=fn,
        strict_json_schema=False,
    )


def _agent(tools: list[FunctionTool], *, name: str = "Root Agent", prompt: str = "ROOT") -> Any:
    class _StubAgent:
        def __init__(self) -> None:
            self.name = name
            self.instructions = prompt
            self.tools = tools
            self.capabilities: list[Any] = []
            self.run_as = None

    return _StubAgent()


def _finish_tool(coordinator: AgentCoordinator, *, is_root: bool = True) -> FunctionTool:
    name = "finish_scan" if is_root else "agent_finish"
    key = "scan_completed" if is_root else "agent_completed"

    async def _finish(ctx: Any, _raw: str) -> str:
        await coordinator.set_status(ctx.context["agent_id"], "completed")
        return json.dumps({"success": True, key: True})

    return _tool(name, _finish)


def _call_req(tool_name: str, call_id: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "subtype": "mcp_message",
        "server_name": "strix",
        "message": {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": args or {},
                "_meta": {"claudecode/toolUseId": call_id},
            },
        },
        "expect": {"response": {"mcp_response": {"result": {"isError": False}}}},
    }


def _post_hook(call_id: str, *, stop: bool = True) -> dict[str, Any]:
    return {
        "subtype": "hook_callback",
        "callback_id": POST_TOOL_USE_CALLBACK,
        "tool_use_id": call_id,
        "input": {"hook_event_name": "PostToolUse"},
        "expect": {
            "subtype": "success",
            "response": {"continue": False} if stop else {},
        },
    }


def _finish_steps(msg_id: str = "m_fin", call_id: str = "c_fin") -> list[dict[str, Any]]:
    return [
        {
            "op": "assistant",
            "id": msg_id,
            "content": [
                {"type": "tool_use", "id": call_id, "name": "mcp__strix__finish_scan", "input": {}}
            ],
        },
        {"op": "control", "requests": [_call_req("finish_scan", call_id)]},
        {"op": "control", "requests": [_post_hook(call_id, stop=True)]},
        {"op": "result", "stop_reason": "tool_use", "result": ""},
    ]


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


async def _run_root(
    engine: ClaudeCodeEngine,
    coordinator: AgentCoordinator,
    agent: Any,
    db_path: Path,
    *,
    initial_input: str = "Begin.",
    interactive: bool = False,
    max_turns: int = 5,
) -> Any:
    session = engine.open_session("root", db_path)
    try:
        return await run_agent_loop(
            agent=agent,
            initial_input=initial_input,
            run_config=RunConfig(),
            context={
                "coordinator": coordinator,
                "agent_id": "root",
                "parent_id": None,
                "interactive": interactive,
                ENGINE_KEY: engine,
            },
            max_turns=max_turns,
            coordinator=coordinator,
            agent_id="root",
            interactive=interactive,
            session=session,
        )
    finally:
        session.close()


# -- 1. Rate-limit warning -------------------------------------------------------------------


async def test_rate_limit_warning_records_snapshot_and_notifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report_state: ReportState
) -> None:
    notices: list[str] = []
    scenario = {
        "steps": [
            *START,
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {
                "op": "emit",
                "message": {
                    "type": "rate_limit_event",
                    "rate_limit_info": {
                        "status": "allowed_warning",
                        "rateLimitType": "five_hour",
                        "utilization": 0.92,
                        "resetsAt": 1900000000,
                    },
                },
            },
            *_finish_steps(),
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        binary=FAKE,
        command_prefix=[sys.executable],
        status_sink=notices.append,
    )
    try:
        await _run_root(
            engine,
            coordinator,
            _agent([_finish_tool(coordinator)]),
            tmp_path / ".state" / "agents.db",
        )
    finally:
        await engine.aclose()

    assert coordinator.statuses["root"] == "completed"
    assert any("allowed_warning" in n and "92%" in n for n in notices)
    cc_info = report_state.run_record["llm"]["claude_code"]
    assert cc_info["rate_limits"]["status"] == "allowed_warning"
    assert cc_info["rate_limits"]["utilization"] == pytest.approx(0.92)


# -- 2. Rate-limit rejected: stop vs wait vs weekly vs >MAX_WAIT ----------------------------


async def test_rate_limit_rejected_stop_policy_raises_without_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_ON_RATE_LIMIT", "stop")
    scenario = {
        "steps": [
            *START,
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {
                "op": "emit",
                "message": {
                    "type": "rate_limit_event",
                    "rate_limit_info": {
                        "status": "rejected",
                        "rateLimitType": "five_hour",
                        "utilization": 1.0,
                        "resetsAt": 1900000500,
                    },
                },
            },
            {
                "op": "result",
                "subtype": "error_during_execution",
                "is_error": True,
                "api_error_status": 429,
                "result": "rate limit reached",
            },
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        settings=Settings(),
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    try:
        with pytest.raises(ClaudeCodeRateLimitError) as exc_info:
            await _run_root(
                engine,
                coordinator,
                _agent([_finish_tool(coordinator)]),
                tmp_path / ".state" / "agents.db",
            )
    finally:
        await engine.aclose()

    assert exc_info.value.resets_at == 1900000500
    assert exc_info.value.window == "five_hour"
    assert coordinator.statuses["root"] == "stopped"


async def test_rate_limit_wait_policy_parks_auto_resumes_and_replays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_ON_RATE_LIMIT", "wait")
    monkeypatch.setenv("STRIX_CLAUDE_CODE_RATE_LIMIT_MAX_WAIT", "60")
    notices: list[str] = []
    inbox_log = tmp_path / "inbox.jsonl"
    monkeypatch.setenv("FAKE_CLAUDE_INBOX_LOG", str(inbox_log))

    now = 1_700_000_000.0
    scenario = {
        "steps": [
            *START,
            # First attempt: rejected with a 0.05s reset window.
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {
                "op": "emit",
                "message": {
                    "type": "rate_limit_event",
                    "rate_limit_info": {
                        "status": "rejected",
                        "rateLimitType": "five_hour",
                        "utilization": 1.0,
                        "resetsAt": int(now),
                    },
                },
            },
            {
                "op": "result",
                "subtype": "error_during_execution",
                "is_error": True,
                "api_error_status": 429,
                "result": "five-hour cap hit",
            },
            # Replay after auto-resume: receives carried-over user input and finishes.
            {"op": "expect", "type": "user"},
            {"op": "init"},
            *_finish_steps(),
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        settings=Settings(),
        binary=FAKE,
        command_prefix=[sys.executable],
        status_sink=notices.append,
        rate_limit_buffer_seconds=0.05,
        clock=lambda: now,
    )
    try:
        await _run_root(
            engine,
            coordinator,
            _agent([_finish_tool(coordinator)]),
            tmp_path / ".state" / "agents.db",
            initial_input="UNIQUE-PROMPT-FOR-REPLAY",
        )
    finally:
        await engine.aclose()

    assert coordinator.statuses["root"] == "completed"
    assert any("Rate limited" in n for n in notices)
    assert any("resuming scan" in n for n in notices)
    user_lines = [
        json.loads(line)
        for line in inbox_log.read_text(encoding="utf-8").splitlines()
        if json.loads(line).get("type") == "user"
    ]
    assert len(user_lines) == 2
    assert "UNIQUE-PROMPT-FOR-REPLAY" in json.dumps(user_lines[0])
    assert "UNIQUE-PROMPT-FOR-REPLAY" in json.dumps(user_lines[1])


@pytest.mark.parametrize(
    ("window", "resets_offset"),
    [
        ("seven_day", 5),  # weekly window always stops even when short
        ("five_hour", 9999),  # exceeds rate_limit_max_wait (60s)
    ],
)
async def test_rate_limit_wait_policy_stops_on_weekly_or_excessive_wait(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    window: str,
    resets_offset: int,
) -> None:
    monkeypatch.setenv("STRIX_CLAUDE_CODE_ON_RATE_LIMIT", "wait")
    monkeypatch.setenv("STRIX_CLAUDE_CODE_RATE_LIMIT_MAX_WAIT", "60")
    now = 1_700_000_000.0
    scenario = {
        "steps": [
            *START,
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {
                "op": "emit",
                "message": {
                    "type": "rate_limit_event",
                    "rate_limit_info": {
                        "status": "rejected",
                        "rateLimitType": window,
                        "utilization": 1.0,
                        "resetsAt": int(now) + resets_offset,
                    },
                },
            },
            {
                "op": "result",
                "subtype": "error_during_execution",
                "is_error": True,
                "api_error_status": 429,
                "result": "rate limit reached",
            },
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        settings=Settings(),
        binary=FAKE,
        command_prefix=[sys.executable],
        clock=lambda: now,
    )
    try:
        with pytest.raises(ClaudeCodeRateLimitError) as exc_info:
            await _run_root(
                engine,
                coordinator,
                _agent([_finish_tool(coordinator)]),
                tmp_path / ".state" / "agents.db",
            )
    finally:
        await engine.aclose()

    assert exc_info.value.window == window
    assert coordinator.statuses["root"] == "stopped"


# -- 3. Overloaded / 5xx transient retry -----------------------------------------------------


async def test_overloaded_529_retries_transiently_and_replays_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inbox_log = tmp_path / "inbox.jsonl"
    monkeypatch.setenv("FAKE_CLAUDE_INBOX_LOG", str(inbox_log))
    scenario = {
        "steps": [
            *START,
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {
                "op": "result",
                "subtype": "error_during_execution",
                "is_error": True,
                "api_error_status": 529,
                "result": "Overloaded",
            },
            {"op": "expect", "type": "user"},
            {"op": "init"},
            *_finish_steps(),
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    try:
        await _run_root(
            engine,
            coordinator,
            _agent([_finish_tool(coordinator)]),
            tmp_path / ".state" / "agents.db",
            initial_input="REPLAY-AFTER-529",
        )
    finally:
        await engine.aclose()

    assert coordinator.statuses["root"] == "completed"
    user_lines = [
        json.loads(line)
        for line in inbox_log.read_text(encoding="utf-8").splitlines()
        if json.loads(line).get("type") == "user"
    ]
    assert len(user_lines) == 2
    assert "REPLAY-AFTER-529" in json.dumps(user_lines[1])


# -- 4. Refusal & safety_stops ---------------------------------------------------------------


async def test_refusal_fails_child_notifies_parent_and_records_run_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report_state: ReportState
) -> None:
    scenario = {
        "steps": [
            *START,
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {
                "op": "result",
                "subtype": "success",
                "is_error": False,
                "stop_reason": "refusal",
                "safety_stops": 1,
                "result": "I cannot assist with that request.",
            },
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    sessions_to_close: list[Any] = []
    parent_ctx: dict[str, Any] = {
        "coordinator": coordinator,
        "agent_id": "root",
        "parent_id": None,
        "interactive": False,
        ENGINE_KEY: engine,
    }
    try:
        res = await spawn_child_agent(
            coordinator=coordinator,
            factory=lambda **_k: _agent(
                [_finish_tool(coordinator, is_root=False)], name="Child Refused"
            ),
            agents_db_path=tmp_path / ".state" / "agents.db",
            sessions_to_close=sessions_to_close,
            run_config=RunConfig(),
            max_turns=5,
            interactive=False,
            parent_ctx=parent_ctx,
            name="Child Refused",
            task="Do a task.",
            skills=[],
            parent_history=[],
        )
        child_id = res["agent_id"]
        task = coordinator.runtimes[child_id].task
        assert task is not None
        await asyncio.wait_for(task, timeout=15)
    finally:
        await engine.aclose()
        for s in sessions_to_close:
            s.close()

    assert coordinator.statuses[child_id] == "failed"
    mailbox = coordinator.runtimes["root"].mailbox
    assert any(m.get("from") == child_id for m in mailbox)
    assert report_state.run_record["llm"]["claude_code"]["refusals"] == 1


# -- 5. CLI crash / EOF respawn with --resume and recovered tool results --------------------


async def test_cli_crash_respawns_with_resume_and_recovers_tool_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    counter = tmp_path / "counter.json"
    records = tmp_path / "records.jsonl"
    inbox_log = tmp_path / "inbox.jsonl"
    monkeypatch.setenv("FAKE_CLAUDE_COUNTER", str(counter))
    monkeypatch.setenv("FAKE_CLAUDE_RECORDS", str(records))
    monkeypatch.setenv("FAKE_CLAUDE_INBOX_LOG", str(inbox_log))

    scenario = {
        "invocations": [
            # Spawn 1: invokes probe tool, crashes immediately BEFORE echoing tool_result.
            {
                "steps": [
                    *START,
                    {"op": "expect", "type": "user"},
                    {"op": "init"},
                    {
                        "op": "assistant",
                        "id": "m1",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "call_probe_1",
                                "name": "mcp__strix__probe",
                                "input": {},
                            }
                        ],
                    },
                    {"op": "control", "requests": [_call_req("probe", "call_probe_1")]},
                    {"op": "exit", "code": 137, "stderr": "killed by OOM"},
                ]
            },
            # Spawn 2 (--resume <same sid>): receives [Recovered tool results] and finishes.
            {
                "steps": [
                    *START,
                    {"op": "expect", "type": "user"},
                    {"op": "init"},
                    *_finish_steps("m2", "c_fin_2"),
                ]
            },
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)

    async def _probe(_ctx: Any, _raw: str) -> str:
        return "PROBE-FINDING-SECRET-42"

    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    try:
        await _run_root(
            engine,
            coordinator,
            _agent([_tool("probe", _probe), _finish_tool(coordinator)]),
            tmp_path / ".state" / "agents.db",
        )
    finally:
        await engine.aclose()

    assert coordinator.statuses["root"] == "completed"
    spawns = [json.loads(line) for line in records.read_text(encoding="utf-8").splitlines()]
    assert len(spawns) == 2
    sid1 = spawns[0]["argv"][spawns[0]["argv"].index("--session-id") + 1]
    assert "--resume" in spawns[1]["argv"]
    assert spawns[1]["argv"][spawns[1]["argv"].index("--resume") + 1] == sid1

    user_lines = [
        json.loads(line)
        for line in inbox_log.read_text(encoding="utf-8").splitlines()
        if json.loads(line).get("type") == "user"
    ]
    assert len(user_lines) == 2
    second_user = json.dumps(user_lines[1])
    assert "[Recovered tool results]" in second_user
    assert "PROBE-FINDING-SECRET-42" in second_user


async def test_cli_crash_exhausts_retry_budget_and_notifies_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Keep retry count small so the test finishes fast.
    monkeypatch.setattr(execution, "_MAX_TRANSIENT_MODEL_RETRIES", 2)
    scenario = {
        "steps": [
            *START,
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {"op": "exit", "code": 1, "stderr": "segfault"},
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    sessions_to_close: list[Any] = []
    parent_ctx: dict[str, Any] = {
        "coordinator": coordinator,
        "agent_id": "root",
        "parent_id": None,
        "interactive": False,
        ENGINE_KEY: engine,
    }
    try:
        res = await spawn_child_agent(
            coordinator=coordinator,
            factory=lambda **_k: _agent([], name="Crashy Child"),
            agents_db_path=tmp_path / ".state" / "agents.db",
            sessions_to_close=sessions_to_close,
            run_config=RunConfig(),
            max_turns=5,
            interactive=False,
            parent_ctx=parent_ctx,
            name="Crashy Child",
            task="Crash repeatedly.",
            skills=[],
            parent_history=[],
        )
        child_id = res["agent_id"]
        task = coordinator.runtimes[child_id].task
        assert task is not None
        with pytest.raises(ClaudeCodeProcessError, match="segfault"):
            await asyncio.wait_for(task, timeout=15)
    finally:
        await engine.aclose()
        for s in sessions_to_close:
            s.close()

    assert coordinator.statuses[child_id] == "crashed"
    mailbox = coordinator.runtimes["root"].mailbox
    assert any(m.get("from") == child_id for m in mailbox)


# -- 6. Protocol violation (not transient, includes CLI version, marks failed) ---------------


async def test_protocol_violation_fails_without_retry_and_names_cli_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    records = tmp_path / "records.jsonl"
    monkeypatch.setenv("FAKE_CLAUDE_RECORDS", str(records))
    scenario = {
        "version": "2.1.999",
        "steps": [
            *START,
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {"op": "raw", "text": "NOT-VALID-JSON{{{"},
        ],
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    try:
        with pytest.raises(ClaudeCodeProtocolError, match=r"2\.1\.999"):
            await _run_root(
                engine,
                coordinator,
                _agent([_finish_tool(coordinator)]),
                tmp_path / ".state" / "agents.db",
            )
    finally:
        await engine.aclose()

    assert coordinator.statuses["root"] == "failed"
    # Not transient: spawned only once.
    assert len(records.read_text(encoding="utf-8").splitlines()) == 1


# -- 7. Auth expiry mid-scan (401 and auth_status) ------------------------------------------


@pytest.mark.parametrize("mode", ["401", "auth_status"])
async def test_auth_expiry_is_not_transient_and_marks_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    records = tmp_path / "records.jsonl"
    monkeypatch.setenv("FAKE_CLAUDE_RECORDS", str(records))
    if mode == "401":
        steps = [
            *START,
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {
                "op": "result",
                "subtype": "error_during_execution",
                "is_error": True,
                "api_error_status": 401,
                "result": "OAuth token has expired",
            },
        ]
    else:
        steps = [
            *START,
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {
                "op": "emit",
                "message": {
                    "type": "auth_status",
                    "isAuthenticating": False,
                    "error": "OAuth session expired",
                },
            },
            {"op": "wait_interrupt"},
        ]
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps({"steps": steps}))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    try:
        with pytest.raises(ClaudeCodeAuthError, match="claude auth login"):
            await _run_root(
                engine,
                coordinator,
                _agent([_finish_tool(coordinator)]),
                tmp_path / ".state" / "agents.db",
            )
    finally:
        await engine.aclose()

    assert coordinator.statuses["root"] == "stopped"
    assert len(records.read_text(encoding="utf-8").splitlines()) == 1


# -- 8. Ctrl-C / CancelledError leaves no orphan worker or grandchild PIDs ------------------


async def test_cancelled_error_cleans_up_worker_and_process_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    child_pid_ready = asyncio.Event()
    child_pids: list[int] = []
    worker_pids: list[int] = []

    scenario = {
        "steps": [
            *START,
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {"op": "spawn_child"},
            {"op": "ignore_sigterm"},
            {"op": "hang"},
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=tmp_path / ".state",
        binary=FAKE,
        command_prefix=[sys.executable],
    )

    # Tap SystemMessage(fake_child) so we capture the spawned grandchild PID before cancelling.
    original_receive = AgentWorker.receive_turn

    async def _tapped(self: AgentWorker) -> Any:
        if self.process and self.process.pid:
            worker_pids.append(self.process.pid)
        async for msg in original_receive(self):
            if isinstance(msg, SystemMessage) and msg.subtype == "fake_child":
                child_pids.append(int(msg.raw["pid"]))
                child_pid_ready.set()
            yield msg

    monkeypatch.setattr(AgentWorker, "receive_turn", _tapped)

    task = asyncio.create_task(
        _run_root(
            engine,
            coordinator,
            _agent([_finish_tool(coordinator)]),
            tmp_path / ".state" / "agents.db",
        )
    )
    await asyncio.wait_for(child_pid_ready.wait(), timeout=10)
    assert worker_pids and child_pids
    assert _pid_alive(worker_pids[0])
    assert _pid_alive(child_pids[0])

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await engine.aclose()

    # Give the OS a moment to finish reaping SIGKILLed processes.
    for _ in range(20):
        if not _pid_alive(worker_pids[0]) and not _pid_alive(child_pids[0]):
            break
        await asyncio.sleep(0.05)

    assert not _pid_alive(worker_pids[0])
    assert not _pid_alive(child_pids[0])
    assert worker_pids[0] not in live_worker_pids()


# -- 9. Per-request timing events in llm_requests[] (§6.3) ----------------------------------


async def test_request_log_emits_claude_code_timing_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    emitted: list[request_log.LlmRequestEvent] = []
    request_log.register_sink(emitted.append)

    scenario = {
        "steps": [
            *START,
            {"op": "expect", "type": "user"},
            {"op": "init"},
            {
                "op": "emit",
                "message": {
                    "type": "stream_event",
                    "parent_tool_use_id": None,
                    "event": {"type": "message_start"},
                },
            },
            {
                "op": "emit",
                "message": {
                    "type": "stream_event",
                    "parent_tool_use_id": None,
                    "event": {
                        "type": "content_block_delta",
                        "delta": {"type": "text_delta", "text": "Done."},
                    },
                },
            },
            *_finish_steps("m_timed", "c_timed"),
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku", record_tool_timings=True),
        state_dir=tmp_path / ".state",
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    try:
        await _run_root(
            engine,
            coordinator,
            _agent([_finish_tool(coordinator)]),
            tmp_path / ".state" / "agents.db",
        )
    finally:
        request_log.unregister_sink(emitted.append)
        await engine.aclose()

    assert len(emitted) == 1
    ev = emitted[0]
    assert ev.route == "claude-code"
    assert ev.provider == "anthropic"
    assert ev.outcome == "success"
    assert ev.response_id == "m_timed"
    assert ev.agent_id == "root"
    assert ev.time_to_first_token_ms is not None
    assert ev.input_tokens == 10
    assert ev.output_tokens == 5
