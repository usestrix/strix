"""Multi-agent graph, session registry, hibernation and resume tests (design §4.5-4.6, WP5)."""

from __future__ import annotations

import asyncio
import inspect
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from agents import RunConfig
from agents.tool import FunctionTool
from agents.tool_context import ToolContext

from strix.config import loader as config_loader
from strix.config.settings import Settings
from strix.core.agents import AgentCoordinator
from strix.core.engine import ENGINE_KEY
from strix.core.execution import respawn_subagents, run_agent_loop, spawn_child_agent
from strix.interface.tui.live_view import TuiLiveView
from strix.llm.claude_code.engine import ClaudeCodeEngine
from strix.llm.claude_code.mirror import MirrorSession, bridged_tool_call
from strix.llm.claude_code.registry import REGISTRY_FILENAME, SessionEntry, SessionRegistry
from strix.llm.claude_code.usage import UsageMeter
from strix.report.state import ReportState, set_global_report_state
from strix.tools.agents_graph.tools import (
    agent_finish,
    create_agent,
    stop_agent,
    wait_for_agents,
)
from strix.tools.wait_for_user.tool import wait_for_user


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


FAKE = Path(__file__).parent / "fixtures" / "fake_claude.py"


@pytest.fixture(autouse=True)
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    for name in (
        "CLAUDE_CONFIG_DIR",
        "STRIX_CLAUDE_CODE_CONFIG_DIR",
        "STRIX_CLAUDE_CODE_MAX_PROCESSES",
        "STRIX_REASONING_EFFORT",
        "STRIX_SUBAGENT_LLM",
        "STRIX_SUBAGENT_REASONING_EFFORT",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(config_loader, "_DEFAULT_PATH", tmp_path / "no-cli-config.json")
    monkeypatch.setattr(config_loader, "_override", None)
    monkeypatch.setattr(config_loader, "_cached", None)
    state = ReportState(run_name="cc-graph-test")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


def _tool(name: str, invoke: Callable[[Any, str], Any]) -> FunctionTool:
    async def on_invoke(ctx: Any, raw: str) -> Any:
        result = invoke(ctx, raw)
        return await result if inspect.isawaitable(result) else result

    return FunctionTool(
        name=name,
        description=name,
        params_json_schema={"type": "object", "properties": {}},
        on_invoke_tool=on_invoke,
        strict_json_schema=False,
    )


def _finish_scan_tool(coordinator: AgentCoordinator) -> FunctionTool:
    async def invoke(ctx: Any, _raw: str) -> str:
        await coordinator.set_status(ctx.context["agent_id"], "completed")
        return json.dumps({"success": True, "scan_completed": True})

    return _tool("finish_scan", invoke)


def _echo_tool(name: str = "echo", result: str = "ok", delay: float = 0.0) -> FunctionTool:
    async def invoke(_ctx: Any, _raw: str) -> str:
        if delay:
            await asyncio.sleep(delay)
        return result

    return _tool(name, invoke)


class _StubAgent:
    def __init__(self, name: str, instructions: str, tools: list[FunctionTool]) -> None:
        self.name = name
        self.instructions = instructions
        self.tools = tools
        self.capabilities: list[Any] = []
        self.run_as = None


def _call(
    name: str,
    call_id: str,
    arguments: dict[str, Any] | None = None,
    expect: dict[str, Any] | None = None,
) -> dict[str, Any]:
    req: dict[str, Any] = {
        "subtype": "mcp_message",
        "server_name": "strix",
        "message": {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments or {},
                "_meta": {"claudecode/toolUseId": call_id},
            },
        },
    }
    if expect is not None:
        req["expect"] = {"response": {"mcp_response": {"result": expect}}}
    return req


def _list_tools_req() -> dict[str, Any]:
    return {
        "subtype": "mcp_message",
        "server_name": "strix",
        "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    }


def _hook(call_id: str, reply: dict[str, Any]) -> dict[str, Any]:
    return {
        "subtype": "hook_callback",
        "callback_id": "strix_post",
        "tool_use_id": call_id,
        "input": {"hook_event_name": "PostToolUse"},
        "expect": {"subtype": "success", "response": reply},
    }


def _tool_use(call_id: str, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "type": "tool_use",
        "id": call_id,
        "name": f"mcp__strix__{name}",
        "input": args or {},
    }


START = [{"op": "expect", "type": "control_request", "subtype": "initialize"}]


def _turn_start() -> list[dict[str, Any]]:
    return [{"op": "expect", "type": "user"}, {"op": "init"}]


def _read_records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


# -- persisted inline delivery in agents.db -------------------------------------------------


async def test_mirror_inline_delivery_persists_across_reopen(tmp_path: Path) -> None:
    """Items delivered inline inside a tool result are persisted in SQLite so a reopened
    MirrorSession (after crash, hibernation or strix --resume) never duplicates or drops them."""
    db_path = tmp_path / "agents.db"
    first = MirrorSession("root", db_path)
    try:
        await first.add_items([{"role": "user", "content": "initial task"}])
        pending = await first.take_pending()
        assert [p["content"] for p in pending] == ["initial task"]

        # Mid-turn message written during a bridged tool call (delivered inline).
        with bridged_tool_call(first):
            await first.add_items([{"role": "user", "content": "inline mid-turn msg"}])
        # Another message queued AFTER the tool call (must be delivered on next cycle).
        await first.add_items([{"role": "user", "content": "after-crash follow-up"}])
    finally:
        first.close()

    # Reopen from disk — no in-memory state survives.
    reopened = MirrorSession("root", db_path)
    try:
        pending_after = await reopened.take_pending()
        assert [p["content"] for p in pending_after] == ["after-crash follow-up"]
        # Subsequent call returns nothing.
        assert await reopened.take_pending() == []
    finally:
        reopened.close()


# -- multi-agent graph: create_agent, wait_for_agents, agent_finish -------------------------


async def test_graph_create_agent_child_report_reaches_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Root calls create_agent -> child spawns with child prompt & agent_finish ->
    child finishes and its report reaches parent's wait_for_agents."""
    records_path = tmp_path / "records.jsonl"
    scenario = {
        "by_prompt": {
            "ROOT_MARKER": {
                "steps": [
                    *START,
                    *_turn_start(),
                    {
                        "op": "assistant",
                        "id": "msg_r1",
                        "content": [
                            _tool_use(
                                "call_spawn",
                                "create_agent",
                                {"task": "Check /login for SQLi", "name": "SQLi Specialist"},
                            )
                        ],
                    },
                    {
                        "op": "control",
                        "requests": [
                            _call(
                                "create_agent",
                                "call_spawn",
                                {"task": "Check /login for SQLi", "name": "SQLi Specialist"},
                                {"isError": False},
                            )
                        ],
                    },
                    {
                        "op": "assistant",
                        "id": "msg_r2",
                        "content": [_tool_use("call_wait", "wait_for_agents", {"timeout": 10})],
                    },
                    {
                        "op": "control",
                        "requests": [
                            _call(
                                "wait_for_agents", "call_wait", {"timeout": 10}, {"isError": False}
                            )
                        ],
                    },
                    {
                        "op": "assistant",
                        "id": "msg_r3",
                        "content": [_tool_use("call_fin", "finish_scan")],
                    },
                    {
                        "op": "control",
                        "requests": [_call("finish_scan", "call_fin", expect={"isError": False})],
                    },
                    {"op": "control", "requests": [_hook("call_fin", {"continue": False})]},
                    {"op": "result", "stop_reason": "tool_use", "result": ""},
                ]
            },
            "CHILD_MARKER": {
                "steps": [
                    *START,
                    *_turn_start(),
                    {"op": "control", "requests": [_list_tools_req()]},
                    {
                        "op": "assistant",
                        "id": "msg_c1",
                        "content": [
                            _tool_use(
                                "call_cfin",
                                "agent_finish",
                                {
                                    "result_summary": "Found SQLi in /login",
                                    "findings": ["SQLi on username"],
                                    "success": True,
                                },
                            )
                        ],
                    },
                    {
                        "op": "control",
                        "requests": [
                            _call(
                                "agent_finish",
                                "call_cfin",
                                {
                                    "result_summary": "Found SQLi in /login",
                                    "findings": ["SQLi on username"],
                                    "success": True,
                                },
                                {"isError": False},
                            )
                        ],
                    },
                    {"op": "control", "requests": [_hook("call_cfin", {"continue": False})]},
                    {"op": "result", "stop_reason": "tool_use", "result": ""},
                ]
            },
        }
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))
    monkeypatch.setenv("FAKE_CLAUDE_RECORDS", str(records_path))

    state_dir = tmp_path / ".state"
    agents_db = state_dir / "agents.db"
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)

    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=state_dir,
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    sessions_to_close: list[Any] = []

    def child_factory(*, name: str, skills: list[str]) -> _StubAgent:  # noqa: ARG001
        return _StubAgent(name, f"CHILD_MARKER for {name}", [agent_finish, _echo_tool()])

    wait_outputs: list[str] = []
    orig_wait = wait_for_agents.on_invoke_tool

    async def capture_wait(ctx: Any, raw: str) -> Any:
        out = await orig_wait(ctx, raw)
        wait_outputs.append(str(out))
        return out

    wrapped_wait = FunctionTool(
        name=wait_for_agents.name,
        description=wait_for_agents.description,
        params_json_schema=wait_for_agents.params_json_schema,
        on_invoke_tool=capture_wait,
        strict_json_schema=False,
    )

    root_agent = _StubAgent(
        "Root Agent",
        "ROOT_MARKER system prompt",
        [create_agent, wrapped_wait, _finish_scan_tool(coordinator)],
    )

    async def _spawn(**kwargs: Any) -> dict[str, Any]:
        return await spawn_child_agent(
            coordinator=coordinator,
            factory=child_factory,
            agents_db_path=agents_db,
            sessions_to_close=sessions_to_close,
            run_config=RunConfig(),
            max_turns=5,
            interactive=False,
            **kwargs,
        )

    root_session = engine.open_session("root", agents_db)
    sessions_to_close.append(root_session)
    await coordinator.attach_runtime("root", session=root_session)
    try:
        await run_agent_loop(
            agent=root_agent,
            initial_input="Scan the app",
            run_config=RunConfig(),
            context={
                "coordinator": coordinator,
                "agent_id": "root",
                "parent_id": None,
                "interactive": False,
                "spawn_child_agent": _spawn,
                ENGINE_KEY: engine,
            },
            max_turns=5,
            coordinator=coordinator,
            agent_id="root",
            interactive=False,
            session=root_session,
        )
        # Wait briefly for child task cleanup.
        await asyncio.gather(
            *(r.task for r in coordinator.runtimes.values() if r.task is not None),
            return_exceptions=True,
        )
    finally:
        await engine.aclose()
        for s in sessions_to_close:
            s.close()

    assert coordinator.statuses["root"] == "completed"
    child_ids = [aid for aid, p in coordinator.parent_of.items() if p == "root"]
    assert len(child_ids) == 1
    child_id = child_ids[0]
    assert coordinator.statuses[child_id] == "completed"
    assert wait_outputs and "Found SQLi in /login" in wait_outputs[0]

    # Separate worker processes were spawned with distinct prompts and sessions.
    records = _read_records(records_path)
    assert len(records) == 2
    registry = SessionRegistry(state_dir / REGISTRY_FILENAME)
    assert registry.get("root") is not None
    assert registry.get(child_id) is not None
    assert registry.get("root").session_id != registry.get(child_id).session_id  # type: ignore[union-attr]
    # Child prompt file contains CHILD_MARKER.
    child_prompt = (state_dir / "claude-code" / child_id / "system_prompt.md").read_text()
    assert "CHILD_MARKER" in child_prompt


# -- stop_agent -> after_turn stop on child -------------------------------------------------


async def test_stop_agent_triggers_after_turn_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Calling stop_agent on a running child cancels its stream with after_turn so the
    PostToolUse hook returns continue:false once the in-flight tool finishes."""
    child_tool_started = asyncio.Event()
    release_child_tool = asyncio.Event()

    async def slow_tool(_ctx: Any, _raw: str) -> str:
        child_tool_started.set()
        await release_child_tool.wait()
        return "slow-done"

    scenario = {
        "by_prompt": {
            "CHILD_STOP_MARKER": {
                "steps": [
                    *START,
                    *_turn_start(),
                    {
                        "op": "assistant",
                        "id": "msg_cs1",
                        "content": [_tool_use("call_slow", "slow_op")],
                    },
                    {
                        "op": "control",
                        "requests": [_call("slow_op", "call_slow", expect={"isError": False})],
                    },
                    # After stop_agent ran while slow_op was in flight, PostToolUse must
                    # reply continue:false (after_turn stop).
                    {"op": "control", "requests": [_hook("call_slow", {"continue": False})]},
                    {"op": "result", "stop_reason": "tool_use", "result": ""},
                ]
            }
        }
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    state_dir = tmp_path / ".state"
    agents_db = state_dir / "agents.db"
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)

    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=state_dir,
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

    def child_factory(*, name: str, skills: list[str]) -> _StubAgent:  # noqa: ARG001
        return _StubAgent(name, "CHILD_STOP_MARKER", [_tool("slow_op", slow_tool), agent_finish])

    try:
        spawned = await spawn_child_agent(
            coordinator=coordinator,
            factory=child_factory,
            agents_db_path=agents_db,
            sessions_to_close=sessions_to_close,
            run_config=RunConfig(),
            max_turns=5,
            interactive=False,
            parent_ctx=parent_ctx,
            name="Slow Child",
            task="Run slow op",
            skills=[],
            parent_history=[],
        )
        child_id = spawned["agent_id"]
        await asyncio.wait_for(child_tool_started.wait(), 10.0)

        # Invoke stop_agent from root context while slow_op is in flight.
        stop_ctx: ToolContext[Any] = ToolContext(
            context=parent_ctx,
            tool_name="stop_agent",
            tool_call_id="call_stop",
            tool_arguments=json.dumps({"target_agent_id": child_id}),
        )
        raw_reply = await stop_agent.on_invoke_tool(
            stop_ctx, json.dumps({"target_agent_id": child_id, "reason": "no longer needed"})
        )
        assert json.loads(raw_reply)["success"] is True

        release_child_tool.set()
        child_task = coordinator.runtimes[child_id].task
        assert child_task is not None
        await asyncio.wait_for(child_task, 10.0)
    finally:
        await engine.aclose()
        for s in sessions_to_close:
            s.close()

    assert coordinator.statuses[child_id] == "stopped"


# -- hibernation & process cap --------------------------------------------------------------


async def test_process_cap_hibernates_parked_agent_and_resumes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When live worker count reaches STRIX_CLAUDE_CODE_MAX_PROCESSES, a parked agent is
    hibernated and later wakes with --resume <session_id>."""
    records_path = tmp_path / "records.jsonl"
    monkeypatch.setenv("STRIX_CLAUDE_CODE_MAX_PROCESSES", "1")
    scenario = {
        "by_prompt": {
            "AGENT_A": {
                "steps": [
                    *START,
                    *_turn_start(),
                    {"op": "assistant", "id": "a1", "content": [_tool_use("ca1", "wait_for_user")]},
                    {
                        "op": "control",
                        "requests": [_call("wait_for_user", "ca1", expect={"isError": False})],
                    },
                    {"op": "control", "requests": [_hook("ca1", {"continue": False})]},
                    {"op": "result", "stop_reason": "tool_use", "result": ""},
                ],
                "on_resume": {
                    "steps": [
                        *START,
                        *_turn_start(),
                        {
                            "op": "assistant",
                            "id": "a2",
                            "content": [_tool_use("ca2", "finish_scan")],
                        },
                        {
                            "op": "control",
                            "requests": [_call("finish_scan", "ca2", expect={"isError": False})],
                        },
                        {"op": "control", "requests": [_hook("ca2", {"continue": False})]},
                        {"op": "result", "stop_reason": "tool_use", "result": ""},
                    ]
                },
            },
            "AGENT_B": {
                "steps": [
                    *START,
                    *_turn_start(),
                    {"op": "assistant", "id": "b1", "content": [_tool_use("cb1", "finish_scan")]},
                    {
                        "op": "control",
                        "requests": [_call("finish_scan", "cb1", expect={"isError": False})],
                    },
                    {"op": "control", "requests": [_hook("cb1", {"continue": False})]},
                    {"op": "result", "stop_reason": "tool_use", "result": ""},
                ]
            },
        }
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))
    monkeypatch.setenv("FAKE_CLAUDE_RECORDS", str(records_path))

    state_dir = tmp_path / ".state"
    agents_db = state_dir / "agents.db"
    coordinator = AgentCoordinator()
    await coordinator.register("a", "Agent A", parent_id=None)
    await coordinator.register("b", "Agent B", parent_id="a")

    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku", interactive=True),
        state_dir=state_dir,
        settings=Settings(),
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    sess_a = engine.open_session("a", agents_db)
    sess_b = engine.open_session("b", agents_db)
    await coordinator.attach_runtime("a", session=sess_a, resumable=True)
    await coordinator.attach_runtime("b", session=sess_b, resumable=True)
    agent_a = _StubAgent(
        "Agent A", "AGENT_A prompt", [wait_for_user, _finish_scan_tool(coordinator)]
    )
    agent_b = _StubAgent("Agent B", "AGENT_B prompt", [_finish_scan_tool(coordinator)])
    ctx_a = {
        "coordinator": coordinator,
        "agent_id": "a",
        "parent_id": None,
        "interactive": True,
        ENGINE_KEY: engine,
    }
    ctx_b = {
        "coordinator": coordinator,
        "agent_id": "b",
        "parent_id": "a",
        "interactive": True,
        ENGINE_KEY: engine,
    }

    try:
        # Cycle 1 for Agent A: parks on wait_for_user.
        await sess_a.add_items([{"role": "user", "content": "start A"}])
        stream_a1 = engine.run_streamed(
            agent_a,
            input=[],
            run_config=RunConfig(),
            context=ctx_a,
            max_turns=5,
            session=sess_a,
            hooks=None,
        )
        async for _ in stream_a1.stream_events():
            pass
        assert coordinator.statuses["a"] == "waiting"
        worker_a = engine._workers["a"]
        sid_a = worker_a.session_id
        assert worker_a.process is not None and worker_a.process.running

        # Starting Agent B exceeds max_processes=1, so parked Agent A must hibernate first.
        await sess_b.add_items([{"role": "user", "content": "start B"}])
        stream_b = engine.run_streamed(
            agent_b,
            input=[],
            run_config=RunConfig(),
            context=ctx_b,
            max_turns=5,
            session=sess_b,
            hooks=None,
        )
        async for _ in stream_b.stream_events():
            pass
        assert worker_a.hibernated is True
        assert worker_a.process is None
        assert engine.registry.get("a").hibernated is True  # type: ignore[union-attr]

        # Wake Agent A: must respawn with --resume <sid_a>.
        await sess_a.add_items([{"role": "user", "content": "wake A"}])
        stream_a2 = engine.run_streamed(
            agent_a,
            input=[],
            run_config=RunConfig(),
            context=ctx_a,
            max_turns=5,
            session=sess_a,
            hooks=None,
        )
        async for _ in stream_a2.stream_events():
            pass
        assert worker_a.hibernated is False
        assert coordinator.statuses["a"] == "completed"
    finally:
        await engine.aclose()
        sess_a.close()
        sess_b.close()

    records = _read_records(records_path)
    assert len(records) == 3
    assert "--session-id" in records[0]["argv"]
    assert sid_a in records[0]["argv"]
    assert "--resume" in records[2]["argv"]
    assert sid_a in records[2]["argv"]


async def test_idle_timer_hibernates_parked_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A parked agent idle past hibernation_idle_seconds is automatically hibernated."""
    scenario = {
        "steps": [
            *START,
            *_turn_start(),
            {"op": "assistant", "id": "a1", "content": [_tool_use("ca1", "wait_for_user")]},
            {
                "op": "control",
                "requests": [_call("wait_for_user", "ca1", expect={"isError": False})],
            },
            {"op": "control", "requests": [_hook("ca1", {"continue": False})]},
            {"op": "result", "stop_reason": "tool_use", "result": ""},
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    state_dir = tmp_path / ".state"
    agents_db = state_dir / "agents.db"
    coordinator = AgentCoordinator()
    await coordinator.register("a", "Agent A", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku", interactive=True),
        state_dir=state_dir,
        binary=FAKE,
        command_prefix=[sys.executable],
        hibernation_idle_seconds=0.08,
    )
    sess = engine.open_session("a", agents_db)
    await coordinator.attach_runtime("a", session=sess, resumable=True)
    agent = _StubAgent("Agent A", "prompt", [wait_for_user])
    ctx = {
        "coordinator": coordinator,
        "agent_id": "a",
        "parent_id": None,
        "interactive": True,
        ENGINE_KEY: engine,
    }
    try:
        await sess.add_items([{"role": "user", "content": "hi"}])
        stream = engine.run_streamed(
            agent,
            input=[],
            run_config=RunConfig(),
            context=ctx,
            max_turns=5,
            session=sess,
            hooks=None,
        )
        async for _ in stream.stream_events():
            pass
        worker = engine._workers["a"]
        for _ in range(40):
            if worker.hibernated:
                break
            await asyncio.sleep(0.05)
        assert worker.hibernated is True
        assert worker.process is None
    finally:
        await engine.aclose()
        sess.close()


# -- strix --resume restores sessions from claude_code.json ---------------------------------


async def test_runner_resume_restores_root_and_subagent_sessions_from_registry(  # noqa: PLR0915
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A new ClaudeCodeEngine on the same state_dir resumes root + respawned subagents
    using --resume <sid> from claude_code.json and delivers a new resume instruction."""
    records_path = tmp_path / "records.jsonl"
    inbox_path = tmp_path / "inbox.jsonl"
    root_sid = "11111111-1111-4111-8111-111111111111"
    child_sid = "22222222-2222-4222-8222-222222222222"

    state_dir = tmp_path / ".state"
    agents_db = state_dir / "agents.db"
    cwd = state_dir / "claude-code"

    # Seed prior run state: registry, mirror DB (already delivered initial task), coordinator snap.
    reg = SessionRegistry(state_dir / REGISTRY_FILENAME)
    reg.upsert(
        "root",
        SessionEntry(session_id=root_sid, model="claude-code/haiku", cwd=str(cwd), hibernated=True),
    )
    reg.upsert(
        "child1",
        SessionEntry(
            session_id=child_sid, model="claude-code/haiku", cwd=str(cwd), hibernated=True
        ),
    )

    root_seed_sess = MirrorSession("root", agents_db)
    await root_seed_sess.add_items([{"role": "user", "content": "original task"}])
    await root_seed_sess.take_pending()
    root_seed_sess.close()

    child_seed_sess = MirrorSession("child1", agents_db)
    await child_seed_sess.add_items([{"role": "user", "content": "original child task"}])
    await child_seed_sess.take_pending()
    child_seed_sess.close()

    scenario = {
        "by_prompt": {
            "ROOT_RESUME": {
                "steps": [
                    *START,
                    *_turn_start(),
                    {
                        "op": "assistant",
                        "id": "r_res",
                        "content": [_tool_use("cr1", "finish_scan")],
                    },
                    {
                        "op": "control",
                        "requests": [_call("finish_scan", "cr1", expect={"isError": False})],
                    },
                    {"op": "control", "requests": [_hook("cr1", {"continue": False})]},
                    {"op": "result", "stop_reason": "tool_use", "result": ""},
                ]
            },
            "CHILD_RESUME": {
                "steps": [
                    *START,
                    *_turn_start(),
                    {
                        "op": "assistant",
                        "id": "c_res",
                        "content": [
                            _tool_use(
                                "cc1",
                                "agent_finish",
                                {"result_summary": "resumed child done", "success": True},
                            )
                        ],
                    },
                    {
                        "op": "control",
                        "requests": [
                            _call(
                                "agent_finish",
                                "cc1",
                                {"result_summary": "resumed child done", "success": True},
                                {"isError": False},
                            )
                        ],
                    },
                    {"op": "control", "requests": [_hook("cc1", {"continue": False})]},
                    {"op": "result", "stop_reason": "tool_use", "result": ""},
                ]
            },
        }
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))
    monkeypatch.setenv("FAKE_CLAUDE_RECORDS", str(records_path))
    monkeypatch.setenv("FAKE_CLAUDE_INBOX_LOG", str(inbox_path))

    coordinator = AgentCoordinator()
    await coordinator.restore(
        {
            "statuses": {"root": "running", "child1": "running"},
            "parent_of": {"root": None, "child1": "root"},
            "names": {"root": "Root Agent", "child1": "Worker 1"},
            "metadata": {
                "root": {"task": "t", "skills": []},
                "child1": {"task": "ct", "skills": []},
            },
        }
    )

    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=state_dir,
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    sessions_to_close: list[Any] = []
    root_session = engine.open_session("root", agents_db)
    sessions_to_close.append(root_session)
    await coordinator.attach_runtime("root", session=root_session)
    parent_ctx = {
        "coordinator": coordinator,
        "agent_id": "root",
        "parent_id": None,
        "interactive": False,
        ENGINE_KEY: engine,
    }

    def child_factory(*, name: str, skills: list[str]) -> _StubAgent:  # noqa: ARG001
        return _StubAgent(name, "CHILD_RESUME prompt", [agent_finish])

    try:
        await respawn_subagents(
            coordinator=coordinator,
            factory=child_factory,
            agents_db_path=agents_db,
            sessions_to_close=sessions_to_close,
            run_config=RunConfig(),
            max_turns=5,
            interactive=False,
            parent_ctx=parent_ctx,
            root_id="root",
        )
        # Inject new resume instruction into root as runner.py does.
        await coordinator.send(
            "root",
            {
                "from": "user",
                "type": "instruction",
                "priority": "high",
                "content": "Also test /admin",
            },
        )
        await coordinator.consume_pending("root")

        root_agent = _StubAgent(
            "Root Agent", "ROOT_RESUME prompt", [_finish_scan_tool(coordinator)]
        )
        await run_agent_loop(
            agent=root_agent,
            initial_input=[],
            run_config=RunConfig(),
            context=parent_ctx,
            max_turns=5,
            coordinator=coordinator,
            agent_id="root",
            interactive=False,
            session=root_session,
        )
        await asyncio.gather(
            *(r.task for r in coordinator.runtimes.values() if r.task is not None),
            return_exceptions=True,
        )
    finally:
        await engine.aclose()
        for s in sessions_to_close:
            s.close()

    assert coordinator.statuses["root"] == "completed"
    assert coordinator.statuses["child1"] == "completed"

    records = _read_records(records_path)
    assert len(records) == 2
    resumed_ids = {
        rec["argv"][rec["argv"].index("--resume") + 1]
        for rec in records
        if "--resume" in rec["argv"]
    }
    assert resumed_ids == {root_sid, child_sid}

    # Verify the new resume instruction was sent and the original task was NOT resent.
    user_msgs = [
        "".join(b.get("text", "") for b in line["message"]["content"])
        for line in (json.loads(ln) for ln in inbox_path.read_text().splitlines() if ln)
        if line.get("type") == "user"
    ]
    assert any("Also test /admin" in text for text in user_msgs)
    assert not any("original task" in text for text in user_msgs)


# -- resume-unavailable fallback seeded with checkpoint -------------------------------------


@pytest.mark.parametrize("failure_mode", ["init_exit", "wrong_session_id", "config_dir_changed"])
async def test_resume_unavailable_falls_back_with_mirror_checkpoint(  # noqa: PLR0915
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_mode: str
) -> None:
    """When --resume fails (CLI exit, mismatched session_id, or changed CLAUDE_CONFIG_DIR),
    the engine starts a new session seeded with a <conversation-checkpoint> summary plus
    recent mirror history."""
    records_path = tmp_path / "records.jsonl"
    inbox_path = tmp_path / "inbox.jsonl"
    old_sid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    state_dir = tmp_path / ".state"
    agents_db = state_dir / "agents.db"
    cwd = state_dir / "claude-code"

    reg = SessionRegistry(state_dir / REGISTRY_FILENAME)
    reg.upsert(
        "root",
        SessionEntry(
            session_id=old_sid,
            model="claude-code/haiku",
            config_dir="/other/profile" if failure_mode == "config_dir_changed" else None,
            cwd=str(cwd),
            hibernated=True,
        ),
    )

    # Seed enough prior mirror history to produce both an older summarised head and recent tail.
    seed_sess = MirrorSession("root", agents_db)
    await seed_sess.add_items(
        [
            {"role": "user", "content": "Initial target: https://example.test " + ("x" * 1600)},
            {"role": "assistant", "content": "Found SQLi in /login param=user " + ("y" * 1600)},
            {"role": "user", "content": "Check /api/v1/users next."},
        ]
    )
    await seed_sess.take_pending()
    # Add one undelivered message that arrived after the previous run stopped.
    await seed_sess.add_items([{"role": "user", "content": "New resume instruction: check /admin"}])
    seed_sess.close()

    fresh_steps = [
        *START,
        *_turn_start(),
        {"op": "assistant", "id": "fb1", "content": [_tool_use("cfb1", "finish_scan")]},
        {"op": "control", "requests": [_call("finish_scan", "cfb1", expect={"isError": False})]},
        {"op": "control", "requests": [_hook("cfb1", {"continue": False})]},
        {"op": "result", "stop_reason": "tool_use", "result": ""},
    ]
    if failure_mode == "init_exit":
        on_resume: dict[str, Any] = {
            "steps": [
                {
                    "op": "exit",
                    "code": 1,
                    "stderr": f"No conversation found with session ID: {old_sid}\n",
                }
            ]
        }
    elif failure_mode == "wrong_session_id":
        on_resume = {
            "session_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "steps": [*START, *_turn_start()],
        }
    else:
        on_resume = {"steps": [{"op": "exit", "code": 9, "stderr": "should not attempt --resume"}]}

    scenario = {"steps": fresh_steps, "on_resume": on_resume}
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))
    monkeypatch.setenv("FAKE_CLAUDE_RECORDS", str(records_path))
    monkeypatch.setenv("FAKE_CLAUDE_INBOX_LOG", str(inbox_path))
    # Keep a small recent tail so the older turns are summarised.
    monkeypatch.setenv("STRIX_CONTEXT_KEEP_TOKENS", "50")

    summary_prompts: list[str] = []

    async def fake_summarizer(prompt: str) -> str:
        summary_prompts.append(prompt)
        return "## Objective\nTest example.test\n## Vulnerabilities & Findings\n- SQLi on /login"

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=state_dir,
        settings=Settings(),
        binary=FAKE,
        command_prefix=[sys.executable],
        summarizer=fake_summarizer,
    )
    root_session = engine.open_session("root", agents_db)
    root_agent = _StubAgent("Root Agent", "fallback test prompt", [_finish_scan_tool(coordinator)])
    try:
        await run_agent_loop(
            agent=root_agent,
            initial_input=[],
            run_config=RunConfig(),
            context={
                "coordinator": coordinator,
                "agent_id": "root",
                "parent_id": None,
                "interactive": False,
                ENGINE_KEY: engine,
            },
            max_turns=5,
            coordinator=coordinator,
            agent_id="root",
            interactive=False,
            session=root_session,
        )
    finally:
        await engine.aclose()
        root_session.close()

    assert coordinator.statuses["root"] == "completed"
    assert summary_prompts, "expected fallback summariser to run on older mirror items"

    records = _read_records(records_path)
    last_argv = records[-1]["argv"]
    assert "--session-id" in last_argv
    new_sid = last_argv[last_argv.index("--session-id") + 1]
    assert new_sid != old_sid
    assert SessionRegistry(state_dir / REGISTRY_FILENAME).get("root").session_id == new_sid  # type: ignore[union-attr]

    # The first user message on the new session carries the checkpoint, recent history,
    # and the undelivered resume instruction (only once).
    user_msgs = [
        "\n".join(b.get("text", "") for b in line["message"]["content"])
        for line in (json.loads(ln) for ln in inbox_path.read_text().splitlines() if ln)
        if line.get("type") == "user"
    ]
    final_user = user_msgs[-1]
    assert "<conversation-checkpoint>" in final_user
    assert "SQLi on /login" in final_user
    assert "Check /api/v1/users next." in final_user
    assert final_user.count("New resume instruction: check /admin") == 1


# -- prompt hash change disables snapshot on resume (§10 #13) -------------------------------


async def test_prompt_hash_change_disables_system_prompt_snapshot_on_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    records_path = tmp_path / "records.jsonl"
    state_dir = tmp_path / ".state"
    agents_db = state_dir / "agents.db"
    cwd = state_dir / "claude-code"
    sid = "33333333-3333-4333-8333-333333333333"

    reg = SessionRegistry(state_dir / REGISTRY_FILENAME)
    reg.upsert(
        "root",
        SessionEntry(
            session_id=sid,
            model="claude-code/haiku",
            cwd=str(cwd),
            hibernated=True,
            prompt_hash="old-prompt-hash",
        ),
    )
    scenario = {
        "steps": [
            *START,
            *_turn_start(),
            {"op": "assistant", "id": "p1", "content": [_tool_use("cp1", "finish_scan")]},
            {"op": "control", "requests": [_call("finish_scan", "cp1", expect={"isError": False})]},
            {"op": "control", "requests": [_hook("cp1", {"continue": False})]},
            {"op": "result", "stop_reason": "tool_use", "result": ""},
        ]
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))
    monkeypatch.setenv("FAKE_CLAUDE_RECORDS", str(records_path))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/haiku",
        meter=UsageMeter(model="claude-code/haiku"),
        state_dir=state_dir,
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    sess = engine.open_session("root", agents_db)
    try:
        await run_agent_loop(
            agent=_StubAgent("Root Agent", "NEW UPDATED PROMPT", [_finish_scan_tool(coordinator)]),
            initial_input="continue",
            run_config=RunConfig(),
            context={
                "coordinator": coordinator,
                "agent_id": "root",
                "parent_id": None,
                "interactive": False,
                ENGINE_KEY: engine,
            },
            max_turns=5,
            coordinator=coordinator,
            agent_id="root",
            interactive=False,
            session=sess,
        )
    finally:
        await engine.aclose()
        sess.close()

    records = _read_records(records_path)
    assert len(records) == 1
    argv = records[0]["argv"]
    assert "--resume" in argv
    assert "--system-prompt-snapshot" in argv
    assert argv[argv.index("--system-prompt-snapshot") + 1] == "off"


# -- per-role models (root vs subagent) -----------------------------------------------------


def _argv_flag(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


async def test_per_role_models_argv_cost_run_json_and_tui_records(  # noqa: PLR0915
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report_state: ReportState
) -> None:
    """Root uses opus/high and child uses sonnet/medium; run.json, cost, registry and TUI
    records all reflect each agent's resolved model."""
    records_path = tmp_path / "records.jsonl"
    state_dir = report_state.get_run_dir() / ".state"
    agents_db = state_dir / "agents.db"

    root_scenario = {
        "model": "claude-opus-4-6",
        "steps": [
            *START,
            *_turn_start(),
            {
                "op": "assistant",
                "id": "r-m1",
                "model": "claude-opus-4-6",
                "usage": {"input_tokens": 100, "output_tokens": 50},
                "content": [
                    _tool_use(
                        "rc1",
                        "create_agent",
                        {"task": "Check /api", "name": "API Worker", "inherit_context": False},
                    )
                ],
            },
            {
                "op": "control",
                "requests": [
                    _call(
                        "create_agent",
                        "rc1",
                        {"task": "Check /api", "name": "API Worker", "inherit_context": False},
                        expect={"isError": False},
                    )
                ],
            },
            {"op": "control", "requests": [_hook("rc1", {})]},
            {
                "op": "assistant",
                "id": "r-m2",
                "model": "claude-opus-4-6",
                "usage": {"input_tokens": 100, "output_tokens": 20},
                "content": [_tool_use("rc2", "wait_for_agents", {"timeout": 10})],
            },
            {
                "op": "control",
                "requests": [
                    _call("wait_for_agents", "rc2", {"timeout": 10}, expect={"isError": False})
                ],
            },
            {
                "op": "assistant",
                "id": "r-m3",
                "model": "claude-opus-4-6",
                "usage": {"input_tokens": 100, "output_tokens": 30},
                "content": [_tool_use("rc3", "finish_scan")],
            },
            {"op": "control", "requests": [_call("finish_scan", "rc3", expect={"isError": False})]},
            {"op": "control", "requests": [_hook("rc3", {"continue": False})]},
            {
                "op": "result",
                "stop_reason": "tool_use",
                "total_cost_usd": 0.55,
                "modelUsage": {
                    "claude-opus-4-6": {
                        "inputTokens": 300,
                        "outputTokens": 100,
                        "costUSD": 0.55,
                        "contextWindow": 200_000,
                    }
                },
                "result": "",
            },
        ],
    }
    child_scenario = {
        "model": "claude-sonnet-4-6",
        "steps": [
            *START,
            *_turn_start(),
            {
                "op": "assistant",
                "id": "c-m1",
                "model": "claude-sonnet-4-6",
                "usage": {"input_tokens": 100, "output_tokens": 50},
                "content": [
                    _tool_use(
                        "cc1",
                        "agent_finish",
                        {"result_summary": "API checked", "success": True},
                    )
                ],
            },
            {
                "op": "control",
                "requests": [
                    _call(
                        "agent_finish",
                        "cc1",
                        {"result_summary": "API checked", "success": True},
                        expect={"isError": False},
                    )
                ],
            },
            {"op": "control", "requests": [_hook("cc1", {"continue": False})]},
            {
                "op": "result",
                "stop_reason": "tool_use",
                "total_cost_usd": 0.05,
                "modelUsage": {
                    "claude-sonnet-4-6": {
                        "inputTokens": 100,
                        "outputTokens": 50,
                        "costUSD": 0.05,
                        "contextWindow": 200_000,
                    }
                },
                "result": "",
            },
        ],
    }
    scenario = {"by_prompt": {"ROOT_MARKER": root_scenario, "CHILD_MARKER": child_scenario}}
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))
    monkeypatch.setenv("FAKE_CLAUDE_RECORDS", str(records_path))
    monkeypatch.setenv("STRIX_LLM", "claude-code/opus")
    monkeypatch.setenv("STRIX_REASONING_EFFORT", "high")
    monkeypatch.setenv("STRIX_SUBAGENT_LLM", "claude-code/sonnet")
    monkeypatch.setenv("STRIX_SUBAGENT_REASONING_EFFORT", "medium")

    coordinator = AgentCoordinator()
    coordinator.set_snapshot_path(state_dir / "agents.json")
    await coordinator.register("root", "Root Agent", parent_id=None)

    engine = ClaudeCodeEngine(
        model="claude-code/opus",
        meter=UsageMeter(model="claude-code/opus"),
        state_dir=state_dir,
        settings=Settings(),
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    sessions: list[Any] = []

    def child_factory(*, name: str, skills: list[str]) -> _StubAgent:
        del skills
        return _StubAgent(name, "CHILD_MARKER: you are a child agent", [agent_finish])

    async def spawn(**kwargs: Any) -> dict[str, Any]:
        return await spawn_child_agent(
            coordinator=coordinator,
            factory=child_factory,
            agents_db_path=agents_db,
            sessions_to_close=sessions,
            run_config=RunConfig(),
            max_turns=5,
            interactive=False,
            **kwargs,
        )

    root_agent = _StubAgent(
        "Root Agent",
        "ROOT_MARKER: you are the root agent",
        [create_agent, wait_for_agents, _finish_scan_tool(coordinator)],
    )
    root_session = engine.open_session("root", agents_db)
    sessions.append(root_session)
    try:
        await run_agent_loop(
            agent=root_agent,
            initial_input="start",
            run_config=RunConfig(),
            context={
                "coordinator": coordinator,
                "agent_id": "root",
                "parent_id": None,
                "interactive": False,
                "spawn_child_agent": spawn,
                ENGINE_KEY: engine,
            },
            max_turns=5,
            coordinator=coordinator,
            agent_id="root",
            interactive=False,
            session=root_session,
        )
        await asyncio.gather(
            *(
                rt.task
                for aid, rt in coordinator.runtimes.items()
                if aid != "root" and rt.task is not None
            ),
            return_exceptions=True,
        )
    finally:
        await engine.aclose()
        for s in sessions:
            s.close()

    child_ids = [aid for aid in coordinator.statuses if aid != "root"]
    assert len(child_ids) == 1
    child_id = child_ids[0]
    assert coordinator.statuses["root"] == "completed"
    assert coordinator.statuses[child_id] == "completed"

    # Verify root argv (--model opus --effort high) and child argv (--model sonnet --effort medium).
    records = _read_records(records_path)
    assert len(records) == 2
    by_role: dict[str, list[str]] = {}
    for rec in records:
        argv = rec["argv"]
        prompt_path = Path(_argv_flag(argv, "--system-prompt-file"))
        role = "root" if "ROOT_MARKER" in prompt_path.read_text(encoding="utf-8") else "child"
        by_role[role] = argv
    assert _argv_flag(by_role["root"], "--model") == "opus"
    assert _argv_flag(by_role["root"], "--effort") == "high"
    assert _argv_flag(by_role["child"], "--model") == "sonnet"
    assert _argv_flag(by_role["child"], "--effort") == "medium"

    # Verify run.json fields: llm.resolved_model, llm.subagent_resolved_model, agent_models.
    llm = report_state.run_record["llm"]
    assert llm["resolved_model"] == "claude-opus-4-6"
    assert llm["subagent_resolved_model"] == "claude-sonnet-4-6"
    assert llm["claude_code"]["agent_models"] == {
        "root": "claude-opus-4-6",
        child_id: "claude-sonnet-4-6",
    }

    # Verify per-agent usage & per-model cost (exact, not token-ratio split).
    usage = report_state.get_total_llm_usage()
    assert usage["cost"] == pytest.approx(0.60)
    agents_usage = {entry["agent_id"]: entry for entry in usage["agents"]}
    assert agents_usage["root"]["model"] == "claude-opus-4-6"
    assert agents_usage["root"]["cost"] == pytest.approx(0.55)
    assert agents_usage[child_id]["model"] == "claude-sonnet-4-6"
    assert agents_usage[child_id]["cost"] == pytest.approx(0.05)

    # Verify coordinator agents.json metadata & TuiLiveView hydration carry per-agent model.
    assert coordinator.metadata["root"]["model"] == "claude-opus-4-6"
    assert coordinator.metadata[child_id]["model"] == "claude-sonnet-4-6"
    live_view = TuiLiveView()
    live_view.hydrate_from_run_dir(report_state.get_run_dir())
    assert live_view.agents["root"]["model"] == "claude-opus-4-6"
    assert live_view.agents[child_id]["model"] == "claude-sonnet-4-6"

    # Verify session registry records per-agent model, resolved_model, and effort.
    reg = SessionRegistry(state_dir / REGISTRY_FILENAME)
    root_entry = reg.get("root")
    child_entry = reg.get(child_id)
    assert root_entry is not None
    assert child_entry is not None
    assert root_entry.model == "claude-code/opus"
    assert root_entry.resolved_model == "claude-opus-4-6"
    assert root_entry.effort == "high"
    assert child_entry.model == "claude-code/sonnet"
    assert child_entry.resolved_model == "claude-sonnet-4-6"
    assert child_entry.effort == "medium"


async def test_wrong_child_model_fails_only_that_child(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When a child CLI reports an unexpected init.model, only that child fails; root completes."""
    state_dir = tmp_path / ".state"
    agents_db = state_dir / "agents.db"

    root_scenario = {
        "model": "claude-opus-4-6",
        "steps": [
            *START,
            *_turn_start(),
            {
                "op": "assistant",
                "id": "r1",
                "content": [
                    _tool_use(
                        "rc1",
                        "create_agent",
                        {"task": "Do work", "name": "Bad Child", "inherit_context": False},
                    )
                ],
            },
            {
                "op": "control",
                "requests": [
                    _call(
                        "create_agent",
                        "rc1",
                        {"task": "Do work", "name": "Bad Child", "inherit_context": False},
                        expect={"isError": False},
                    )
                ],
            },
            {"op": "control", "requests": [_hook("rc1", {})]},
            {
                "op": "assistant",
                "id": "r2",
                "content": [_tool_use("rc2", "wait_for_agents", {"timeout": 10})],
            },
            {
                "op": "control",
                "requests": [
                    _call("wait_for_agents", "rc2", {"timeout": 10}, expect={"isError": False})
                ],
            },
            {
                "op": "assistant",
                "id": "r3",
                "content": [_tool_use("rc3", "finish_scan")],
            },
            {"op": "control", "requests": [_call("finish_scan", "rc3", expect={"isError": False})]},
            {"op": "control", "requests": [_hook("rc3", {"continue": False})]},
            {"op": "result", "stop_reason": "tool_use", "result": ""},
        ],
    }
    # Child asked for sonnet, but fake CLI emits haiku in system/init.
    child_scenario = {
        "model": "claude-haiku-4-5-20251001",
        "steps": [
            *START,
            *_turn_start(),
            {"op": "result", "stop_reason": "end_turn", "result": "never reached"},
        ],
    }
    scenario = {"by_prompt": {"ROOT_OK": root_scenario, "CHILD_WRONG": child_scenario}}
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    engine = ClaudeCodeEngine(
        model="claude-code/opus",
        subagent_model="claude-code/sonnet",
        meter=UsageMeter(model="claude-code/opus"),
        state_dir=state_dir,
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    sessions: list[Any] = []

    def child_factory(*, name: str, skills: list[str]) -> _StubAgent:
        del skills
        return _StubAgent(name, "CHILD_WRONG: child prompt", [agent_finish])

    async def spawn(**kwargs: Any) -> dict[str, Any]:
        return await spawn_child_agent(
            coordinator=coordinator,
            factory=child_factory,
            agents_db_path=agents_db,
            sessions_to_close=sessions,
            run_config=RunConfig(),
            max_turns=5,
            interactive=False,
            **kwargs,
        )

    root_agent = _StubAgent(
        "Root Agent",
        "ROOT_OK: root prompt",
        [create_agent, wait_for_agents, _finish_scan_tool(coordinator)],
    )
    root_session = engine.open_session("root", agents_db)
    sessions.append(root_session)
    try:
        await run_agent_loop(
            agent=root_agent,
            initial_input="start",
            run_config=RunConfig(),
            context={
                "coordinator": coordinator,
                "agent_id": "root",
                "parent_id": None,
                "interactive": False,
                "spawn_child_agent": spawn,
                ENGINE_KEY: engine,
            },
            max_turns=5,
            coordinator=coordinator,
            agent_id="root",
            interactive=False,
            session=root_session,
        )
        await asyncio.gather(
            *(
                rt.task
                for aid, rt in coordinator.runtimes.items()
                if aid != "root" and rt.task is not None
            ),
            return_exceptions=True,
        )
    finally:
        await engine.aclose()
        for s in sessions:
            s.close()

    child_ids = [aid for aid in coordinator.statuses if aid != "root"]
    assert len(child_ids) == 1
    child_id = child_ids[0]
    assert coordinator.statuses["root"] == "completed"
    assert coordinator.statuses[child_id] in {"failed", "crashed"}
    assert "STRIX_SUBAGENT_LLM" in coordinator.errors.get(child_id, "")
    assert "claude-haiku-4-5-20251001" in coordinator.errors.get(child_id, "")


async def test_resume_keeps_per_role_models_and_falls_back_on_model_change(  # noqa: PLR0915
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Resume keeps root/child models via --resume; changing a role's model triggers fallback."""
    records_path = tmp_path / "records.jsonl"
    state_dir = tmp_path / ".state"
    agents_db = state_dir / "agents.db"
    cwd = state_dir / "claude-code"
    root_sid = "aaaa0000-0000-4000-8000-000000000001"
    child_sid = "bbbb0000-0000-4000-8000-000000000002"

    reg = SessionRegistry(state_dir / REGISTRY_FILENAME)
    reg.upsert(
        "root",
        SessionEntry(
            session_id=root_sid,
            model="claude-code/opus",
            resolved_model="claude-opus-4-6",
            effort="high",
            cwd=str(cwd),
            hibernated=True,
        ),
    )
    reg.upsert(
        "child1",
        SessionEntry(
            session_id=child_sid,
            model="claude-code/sonnet",
            resolved_model="claude-sonnet-4-6",
            effort="medium",
            cwd=str(cwd),
            hibernated=True,
        ),
    )
    # Seed a mirror item for child1 so fallback reconstruction has history.
    child_mirror = MirrorSession("child1", agents_db)
    await child_mirror.record([{"role": "user", "content": "Prior child task"}])
    child_mirror.close()

    def _finish_scenario(
        model_id: str, tool_name: str, args: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return {
            "model": model_id,
            "steps": [
                *START,
                *_turn_start(),
                {"op": "assistant", "id": "m1", "content": [_tool_use("c1", tool_name, args)]},
                {
                    "op": "control",
                    "requests": [_call(tool_name, "c1", args, expect={"isError": False})],
                },
                {"op": "control", "requests": [_hook("c1", {"continue": False})]},
                {"op": "result", "stop_reason": "tool_use", "result": ""},
            ],
        }

    # Phase A: resume with same per-role models -> both use --resume with original models/efforts.
    scenario_a = {
        "by_prompt": {
            "ROOT_RESUME": _finish_scenario("claude-opus-4-6", "finish_scan"),
            "CHILD_RESUME": _finish_scenario(
                "claude-sonnet-4-6", "agent_finish", {"result_summary": "done", "success": True}
            ),
        }
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario_a))
    monkeypatch.setenv("FAKE_CLAUDE_RECORDS", str(records_path))

    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    await coordinator.register("child1", "Child 1", parent_id="root")
    engine_a = ClaudeCodeEngine(
        model="claude-code/opus",
        subagent_model="claude-code/sonnet",
        subagent_reasoning_effort="medium",
        meter=UsageMeter(model="claude-code/opus"),
        state_dir=state_dir,
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    root_sess = engine_a.open_session("root", agents_db)
    child_sess = engine_a.open_session("child1", agents_db)
    try:
        await run_agent_loop(
            agent=_StubAgent("Root Agent", "ROOT_RESUME", [_finish_scan_tool(coordinator)]),
            initial_input="continue root",
            run_config=RunConfig(),
            context={
                "coordinator": coordinator,
                "agent_id": "root",
                "parent_id": None,
                "interactive": False,
                ENGINE_KEY: engine_a,
            },
            max_turns=3,
            coordinator=coordinator,
            agent_id="root",
            interactive=False,
            session=root_sess,
        )
        await run_agent_loop(
            agent=_StubAgent("Child 1", "CHILD_RESUME", [agent_finish]),
            initial_input="continue child",
            run_config=RunConfig(),
            context={
                "coordinator": coordinator,
                "agent_id": "child1",
                "parent_id": "root",
                "interactive": False,
                ENGINE_KEY: engine_a,
            },
            max_turns=3,
            coordinator=coordinator,
            agent_id="child1",
            interactive=False,
            session=child_sess,
        )
    finally:
        await engine_a.aclose()
        root_sess.close()
        child_sess.close()

    records_a = _read_records(records_path)
    assert len(records_a) == 2
    assert _argv_flag(records_a[0]["argv"], "--resume") == root_sid
    assert _argv_flag(records_a[0]["argv"], "--model") == "opus"
    assert _argv_flag(records_a[0]["argv"], "--effort") == "high"
    assert _argv_flag(records_a[1]["argv"], "--resume") == child_sid
    assert _argv_flag(records_a[1]["argv"], "--model") == "sonnet"
    assert _argv_flag(records_a[1]["argv"], "--effort") == "medium"

    # Phase B: resume after changing child model to haiku -> root keeps --resume opus,
    # child switches to a fresh fallback session on haiku.
    records_path.unlink()
    scenario_b = {
        "by_prompt": {
            "ROOT_RESUME": _finish_scenario("claude-opus-4-6", "finish_scan"),
            "CHILD_RESUME": _finish_scenario(
                "claude-haiku-4-5-20251001",
                "agent_finish",
                {"result_summary": "done", "success": True},
            ),
        }
    }
    monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario_b))

    coordinator_b = AgentCoordinator()
    await coordinator_b.register("root", "Root Agent", parent_id=None)
    await coordinator_b.register("child1", "Child 1", parent_id="root")
    engine_b = ClaudeCodeEngine(
        model="claude-code/opus",
        subagent_model="claude-code/haiku",
        subagent_reasoning_effort="low",
        meter=UsageMeter(model="claude-code/opus"),
        state_dir=state_dir,
        binary=FAKE,
        command_prefix=[sys.executable],
    )
    root_sess_b = engine_b.open_session("root", agents_db)
    child_sess_b = engine_b.open_session("child1", agents_db)
    try:
        await run_agent_loop(
            agent=_StubAgent("Root Agent", "ROOT_RESUME", [_finish_scan_tool(coordinator_b)]),
            initial_input="continue root",
            run_config=RunConfig(),
            context={
                "coordinator": coordinator_b,
                "agent_id": "root",
                "parent_id": None,
                "interactive": False,
                ENGINE_KEY: engine_b,
            },
            max_turns=3,
            coordinator=coordinator_b,
            agent_id="root",
            interactive=False,
            session=root_sess_b,
        )
        await run_agent_loop(
            agent=_StubAgent("Child 1", "CHILD_RESUME", [agent_finish]),
            initial_input="continue child",
            run_config=RunConfig(),
            context={
                "coordinator": coordinator_b,
                "agent_id": "child1",
                "parent_id": "root",
                "interactive": False,
                ENGINE_KEY: engine_b,
            },
            max_turns=3,
            coordinator=coordinator_b,
            agent_id="child1",
            interactive=False,
            session=child_sess_b,
        )
    finally:
        await engine_b.aclose()
        root_sess_b.close()
        child_sess_b.close()

    records_b = _read_records(records_path)
    assert len(records_b) == 2
    assert _argv_flag(records_b[0]["argv"], "--resume") == root_sid
    assert _argv_flag(records_b[0]["argv"], "--model") == "opus"
    assert "--session-id" in records_b[1]["argv"]
    assert _argv_flag(records_b[1]["argv"], "--session-id") != child_sid
    assert _argv_flag(records_b[1]["argv"], "--model") == "haiku"
    assert _argv_flag(records_b[1]["argv"], "--effort") == "low"
