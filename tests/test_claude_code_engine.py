"""ClaudeCodeEngine against the fake stream-json CLI (design §4, §8.2, WP4)."""

from __future__ import annotations

import asyncio
import inspect
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from agents import RunConfig
from agents.exceptions import MaxTurnsExceeded
from agents.tool import FunctionTool

from strix.config.claude_code import ClaudeCodeConfigError
from strix.core.agents import AgentCoordinator
from strix.core.engine import ENGINE_KEY
from strix.core.execution import run_agent_loop, spawn_child_agent
from strix.core.hooks import LLM_TURN_KEY, BudgetExceededError, SubagentBudgetReservedError
from strix.llm import context_budget
from strix.llm.claude_code import usage as usage_module
from strix.llm.claude_code.engine import ClaudeCodeEngine
from strix.llm.claude_code.mirror import MirrorSession, bridged_tool_call
from strix.llm.claude_code.usage import UsageMeter
from strix.report.state import ReportState, set_global_report_state


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


FAKE = Path(__file__).parent / "fixtures" / "fake_claude.py"
NUDGE_PREFIX = "Your previous response ended the autonomous run without a lifecycle tool call."


@pytest.fixture(autouse=True)
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="cc-engine-test")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


@pytest.fixture
def fixed_estimate(monkeypatch: pytest.MonkeyPatch) -> Callable[[float], None]:
    """Make every per-message cost estimate a known amount."""

    def _set(amount: float) -> None:
        monkeypatch.setattr(usage_module, "estimate_usage_cost", lambda _u, _m: amount)

    return _set


# -- helpers -----------------------------------------------------------------------------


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


def _finish_tool(coordinator: AgentCoordinator, name: str = "finish_scan") -> FunctionTool:
    key = "scan_completed" if name == "finish_scan" else "agent_completed"

    async def invoke(ctx: Any, _raw: str) -> str:
        await coordinator.set_status(ctx.context["agent_id"], "completed")
        return json.dumps({"success": True, key: True})

    return _tool(name, invoke)


def _echo_tool(name: str, result: str = "ok", delay: float = 0.0) -> FunctionTool:
    async def invoke(_ctx: Any, _raw: str) -> str:
        if delay:
            await asyncio.sleep(delay)
        return result

    return _tool(name, invoke)


class _Agent:
    """The parts of a ``SandboxAgent`` the engine reads (run items keep a weakref)."""

    def __init__(self, tools: list[FunctionTool], name: str, instructions: str) -> None:
        self.name = name
        self.instructions = instructions
        self.tools = tools
        self.capabilities: list[Any] = []
        self.run_as = None


def _agent(
    tools: list[FunctionTool],
    name: str = "Root Agent",
    instructions: str = "STRIX PROMPT<cache_point> TAIL",
) -> Any:
    return _Agent(tools, name, instructions)


def _call(name: str, call_id: str, expect: dict[str, Any] | None = None) -> dict[str, Any]:
    request: dict[str, Any] = {
        "subtype": "mcp_message",
        "server_name": "strix",
        "message": {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": {},
                "_meta": {"claudecode/toolUseId": call_id},
            },
        },
    }
    if expect is not None:
        request["expect"] = {"response": {"mcp_response": {"result": expect}}}
    return request


def _hook(call_id: str, reply: dict[str, Any]) -> dict[str, Any]:
    return {
        "subtype": "hook_callback",
        "callback_id": "strix_post",
        "tool_use_id": call_id,
        "input": {"hook_event_name": "PostToolUse"},
        "expect": {"subtype": "success", "response": reply},
    }


def _tool_use(call_id: str, name: str) -> dict[str, Any]:
    return {"type": "tool_use", "id": call_id, "name": f"mcp__strix__{name}", "input": {}}


START = [{"op": "expect", "type": "control_request", "subtype": "initialize"}]


def _turn_start() -> list[dict[str, Any]]:
    return [{"op": "expect", "type": "user"}, {"op": "init"}]


def _finish_turn(message_id: str = "msg_fin", call_id: str = "toolu_fin") -> list[dict[str, Any]]:
    return [
        *_turn_start(),
        {"op": "assistant", "id": message_id, "content": [_tool_use(call_id, "finish_scan")]},
        {"op": "control", "requests": [_call("finish_scan", call_id, {"isError": False})]},
        {"op": "control", "requests": [_hook(call_id, {"continue": False})]},
        {"op": "result", "stop_reason": "tool_use", "result": ""},
    ]


class Harness:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tmp_path = tmp_path
        self.monkeypatch = monkeypatch
        self.inbox = tmp_path / "inbox.jsonl"
        self.coordinator = AgentCoordinator()
        self.state_dir = tmp_path / ".state"
        self.engine: ClaudeCodeEngine | None = None

    def engine_for(
        self,
        steps: list[dict[str, Any]],
        *,
        scenario: dict[str, Any] | None = None,
        **meter: Any,
    ) -> ClaudeCodeEngine:
        scenario = scenario if scenario is not None else {"steps": steps}
        self.monkeypatch.setenv("FAKE_CLAUDE_SCENARIO", json.dumps(scenario))
        self.monkeypatch.setenv("FAKE_CLAUDE_INBOX_LOG", str(self.inbox))
        self.monkeypatch.setenv("FAKE_CLAUDE_RECORD", str(self.tmp_path / "record.json"))
        meter.setdefault("model", "claude-code/haiku")
        self.engine = ClaudeCodeEngine(
            model="claude-code/haiku",
            meter=UsageMeter(**meter),
            state_dir=self.state_dir,
            binary=FAKE,
            command_prefix=[sys.executable],
        )
        return self.engine

    def session(self, agent_id: str) -> MirrorSession:
        assert self.engine is not None
        return self.engine.open_session(agent_id, self.state_dir / "agents.db")

    def context(self, agent_id: str, parent_id: str | None = None) -> dict[str, Any]:
        return {
            "coordinator": self.coordinator,
            "agent_id": agent_id,
            "parent_id": parent_id,
            "interactive": False,
            ENGINE_KEY: self.engine,
        }

    async def loop(
        self,
        agent: Any,
        *,
        agent_id: str = "root",
        parent_id: str | None = None,
        task: str = "TASK: scan the target",
        max_turns: int = 5,
    ) -> Any:
        return await run_agent_loop(
            agent=agent,
            initial_input=task,
            run_config=RunConfig(),
            context=self.context(agent_id, parent_id),
            max_turns=max_turns,
            coordinator=self.coordinator,
            agent_id=agent_id,
            interactive=False,
            session=self.session(agent_id),
        )

    def lines(self, kind: str | None = None, subtype: str | None = None) -> list[dict[str, Any]]:
        if not self.inbox.exists():
            return []
        lines = [json.loads(line) for line in self.inbox.read_text().splitlines() if line]
        if kind is not None:
            lines = [line for line in lines if line.get("type") == kind]
        if subtype is not None:
            lines = [line for line in lines if line.get("request", {}).get("subtype") == subtype]
        return lines

    def user_texts(self) -> list[list[str]]:
        return [
            [block["text"] for block in line["message"]["content"] if block["type"] == "text"]
            for line in self.lines("user")
        ]

    async def status(self, agent_id: str) -> str | None:
        async with self.coordinator._lock:
            return self.coordinator.statuses.get(agent_id)


@pytest.fixture
def harness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Harness:
    return Harness(tmp_path, monkeypatch)


async def _drain(stream: Any, on_event: Callable[[Any], None] | None = None) -> list[Any]:
    events = []
    async for event in stream.stream_events():
        events.append(event)
        if on_event is not None:
            on_event(event)
    return events


# -- lifecycle ---------------------------------------------------------------------------


async def test_finish_completes_without_another_model_call(
    harness: Harness, report_state: ReportState
) -> None:
    engine = harness.engine_for([*START, *_finish_turn()])
    await harness.coordinator.register("root", "Root Agent", parent_id=None)
    agent = _agent([_finish_tool(harness.coordinator)])

    result = await harness.loop(agent)

    assert await harness.status("root") == "completed"
    assert harness.user_texts() == [["TASK: scan the target"]]
    assert json.loads(result.final_output)["scan_completed"] is True
    # The loop released the agent: its worker process is gone.
    assert engine._workers == {}
    record = json.loads((harness.tmp_path / "record.json").read_text())
    prompt_file = Path(record["argv"][record["argv"].index("--system-prompt-file") + 1])
    assert prompt_file.read_text() == "STRIX PROMPT TAIL"
    usage = report_state.get_total_llm_usage()
    assert usage["requests"] == 1
    llm = report_state.run_record["llm"]
    assert llm["resolved_model"] == "claude-haiku-4-5-20251001"
    assert llm["claude_code"]["sessions"]["root"] == record["argv"][-1]
    assert llm["claude_code"]["cli_version"] == "2.1.331"


async def test_text_only_turn_gets_the_recovery_nudge_as_next_user_message(
    harness: Harness,
) -> None:
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            {"op": "assistant", "id": "msg_t", "content": [{"type": "text", "text": "Hmm."}]},
            {"op": "result"},
            *_finish_turn(),
        ]
    )
    await harness.coordinator.register("root", "Root Agent", parent_id=None)

    await harness.loop(_agent([_finish_tool(harness.coordinator)]))

    assert await harness.status("root") == "completed"
    first, second = harness.user_texts()
    assert first == ["TASK: scan the target"]
    assert len(second) == 1
    assert second[0].startswith(NUDGE_PREFIX)
    assert "recovery attempt 1/5" in second[0]
    # The mirror holds the transcript the viewer replays, nudge included.
    items = await harness.session("root").get_items()
    roles = [(i.get("role"), i.get("type")) for i in items]
    assert roles[:3] == [("user", None), ("assistant", "message"), ("user", None)]
    assert items[-2]["type"] == "function_call"
    assert items[-2]["name"] == "finish_scan"
    assert items[-1]["type"] == "function_call_output"


async def test_error_max_turns_stops_the_agent(
    harness: Harness,
) -> None:
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            {"op": "result", "subtype": "error_max_turns", "is_error": True, "result": None},
        ]
    )
    await harness.coordinator.register("root", "Root Agent", parent_id=None)

    with pytest.raises(MaxTurnsExceeded):
        await harness.loop(_agent([_finish_tool(harness.coordinator)]))

    assert await harness.status("root") == "stopped"


async def test_init_with_another_model_fails_the_agent(
    harness: Harness,
) -> None:
    harness.engine_for([*START, {"op": "expect", "type": "user"}, {"op": "init", "model": "x"}])
    await harness.coordinator.register("root", "Root Agent", parent_id=None)

    with pytest.raises(ClaudeCodeConfigError, match="runs model 'x'"):
        await harness.loop(_agent([]))
    assert await harness.status("root") == "crashed"


async def test_root_spawns_a_child_on_its_own_worker(harness: Harness) -> None:
    root_steps = [
        *START,
        *_turn_start(),
        {"op": "assistant", "id": "r1", "content": [_tool_use("toolu_s", "spawn")]},
        {"op": "control", "requests": [_call("spawn", "toolu_s")]},
        {"op": "control", "requests": [_hook("toolu_s", {})]},
        {"op": "assistant", "id": "r2", "content": [_tool_use("toolu_w", "wait_child")]},
        {
            "op": "control",
            "requests": [
                _call(
                    "wait_child", "toolu_w", {"content": [{"type": "text", "text": "child done"}]}
                )
            ],
        },
        {"op": "control", "requests": [_hook("toolu_w", {})]},
        *_finish_turn("r3")[2:],
    ]
    child_steps = [
        *START,
        *_turn_start(),
        {"op": "assistant", "id": "c1", "content": [_tool_use("toolu_f", "agent_finish")]},
        {"op": "control", "requests": [_call("agent_finish", "toolu_f")]},
        {"op": "control", "requests": [_hook("toolu_f", {"continue": False})]},
        {"op": "result", "stop_reason": "tool_use"},
    ]
    engine = harness.engine_for(
        [],
        scenario={
            "by_prompt": {
                "ROOT PROMPT": {"steps": root_steps},
                "CHILD PROMPT": {"steps": child_steps},
            }
        },
    )
    coordinator = harness.coordinator
    await coordinator.register("root", "Root Agent", parent_id=None)
    spawned: dict[str, Any] = {}
    sessions: list[Any] = []

    def child_factory(*, name: str, skills: list[str]) -> Any:
        del skills
        return _agent([_finish_tool(coordinator, "agent_finish")], name, "CHILD PROMPT")

    async def spawn(ctx: Any, _raw: str) -> str:
        result = await spawn_child_agent(
            coordinator=coordinator,
            factory=child_factory,
            agents_db_path=harness.state_dir / "agents.db",
            sessions_to_close=sessions,
            run_config=RunConfig(),
            max_turns=5,
            interactive=False,
            parent_ctx=ctx.context,
            name="Child",
            task="CHILD TASK: check the login form",
            skills=[],
            parent_history=[],
        )
        spawned.update(result)
        return json.dumps(result)

    pids: dict[str, int | None] = {}

    async def wait_child(_ctx: Any, _raw: str) -> str:
        for _ in range(1000):
            pids.update({aid: w.process.pid for aid, w in engine._workers.items() if w.process})
            if await harness.status(spawned["agent_id"]) == "completed":
                return "child done"
            await asyncio.sleep(0.01)
        return "timeout"

    root = _agent(
        [_tool("spawn", spawn), _tool("wait_child", wait_child), _finish_tool(coordinator)],
        instructions="ROOT PROMPT",
    )
    await harness.loop(root)

    child_id = spawned["agent_id"]
    assert await harness.status("root") == "completed"
    assert await harness.status(child_id) == "completed"
    # Two workers ran side by side, one per agent; both are released now.
    assert set(pids) == {"root", child_id}
    assert pids["root"] != pids[child_id]
    assert engine._workers == {}
    child_users = [t for t in harness.user_texts() if any("CHILD TASK" in x for x in t)]
    assert len(child_users) == 1
    child_items = await harness.session(child_id).get_items()
    assert [i.get("name") for i in child_items if i.get("type") == "function_call"] == [
        "agent_finish"
    ]
    # The child's opening input was written inside the root's tool call, yet it went
    # to the child's worker, not into the root's tool result.
    root_replies = json.dumps(harness.lines("control_response"))
    assert root_replies.count("CHILD TASK") == 0


# -- budgets -----------------------------------------------------------------------------


async def test_stop_policy_budget_crossing_interrupts_and_stops_the_scan(
    harness: Harness, fixed_estimate: Callable[[float], None]
) -> None:
    fixed_estimate(1.0)
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            {"op": "assistant", "id": "msg_1", "content": [_tool_use("toolu_1", "exec_command")]},
            {"op": "wait_interrupt"},
        ],
        max_budget_usd=0.5,
    )
    await harness.coordinator.register("root", "Root Agent", parent_id=None)
    executed: list[str] = []
    exec_tool = _tool("exec_command", lambda _c, _r: executed.append("ran") or "ran")

    with pytest.raises(BudgetExceededError):
        await harness.loop(_agent([exec_tool, _finish_tool(harness.coordinator)]))

    assert harness.coordinator.budget_stopped
    assert await harness.status("root") == "stopped"
    assert len(harness.lines("control_request", "interrupt")) == 1
    assert executed == []


async def test_subagent_reserve_stops_only_the_child(
    harness: Harness, fixed_estimate: Callable[[float], None]
) -> None:
    fixed_estimate(0.95)
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            {"op": "assistant", "id": "msg_1", "content": [{"type": "text", "text": "x"}]},
            {"op": "wait_interrupt"},
        ],
        max_budget_usd=1.0,
    )
    coordinator = harness.coordinator
    await coordinator.register("root", "Root Agent", parent_id=None)
    await coordinator.register("c1", "Child", parent_id="root")

    with pytest.raises(SubagentBudgetReservedError):
        await harness.loop(
            _agent([_finish_tool(coordinator, "agent_finish")], "Child"),
            agent_id="c1",
            parent_id="root",
        )

    assert await harness.status("c1") == "stopped"
    assert not coordinator.budget_stopped
    mailbox = coordinator.runtimes["root"].mailbox
    assert [m["type"] for m in mailbox] == ["budget_reserve_stop"]


async def test_pause_policy_parks_before_the_first_call_and_resumes(
    harness: Harness, report_state: ReportState
) -> None:
    engine = harness.engine_for(
        [*START, *_finish_turn()], max_budget_usd=1.0, budget_policy="pause"
    )
    coordinator = harness.coordinator
    coordinator.set_budget_policy("pause")
    coordinator.set_budget_limit_setter(engine.meter.set_max_budget_usd)
    await coordinator.register("root", "Root Agent", parent_id=None)
    report_state.record_observed_llm_cost(2.0)

    task = asyncio.create_task(harness.loop(_agent([_finish_tool(coordinator)])))
    for _ in range(200):
        if await harness.status("root") == "budget_paused":
            break
        await asyncio.sleep(0.01)
    assert await harness.status("root") == "budget_paused"
    assert harness.lines("user") == []

    await coordinator.resume_budget(max_budget_usd=10.0)
    await asyncio.wait_for(task, 20)

    assert await harness.status("root") == "completed"
    assert harness.user_texts() == [["TASK: scan the target"]]


async def test_warnings_reach_the_model_at_turn_start_and_after_tools(
    harness: Harness, report_state: ReportState, fixed_estimate: Callable[[float], None]
) -> None:
    fixed_estimate(0.0)
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            {"op": "assistant", "id": "msg_1", "content": [_tool_use("toolu_1", "think")]},
            {"op": "control", "requests": [_call("think", "toolu_1")]},
            {"op": "control", "requests": [_hook("toolu_1", {})]},
            *_finish_turn()[2:],
        ],
        max_turns=2,
        max_budget_usd=1.0,
    )
    await harness.coordinator.register("root", "Root Agent", parent_id=None)
    report_state.record_observed_llm_cost(0.75)

    await harness.loop(
        _agent([_echo_tool("think"), _finish_tool(harness.coordinator)]), max_turns=2
    )

    # Turn 1/2 (50%): only the 75% budget notice, ahead of the task.
    [first] = harness.user_texts()
    assert first[0].startswith("[NOTICE] Scan cost budget: $0.75/$1.00 spent (75%).")
    assert first[1:] == ["TASK: scan the target"]
    # After the think result comes turn 2/2: the same texts the SDK hooks inject.
    think, finish = [
        [
            block["text"]
            for block in line["response"]["response"]["mcp_response"]["result"]["content"]
        ]
        for line in harness.lines("control_response")
        if "mcp_response" in line["response"]["response"]
    ]
    assert think[0] == "ok"
    assert think[1].startswith("[CRITICAL] Turn budget: 2/2 used (100%).")
    assert think[2].startswith("[NOTICE] Scan cost budget:")
    # A lifecycle result ends the turn, so nothing is appended to it.
    assert len(finish) == 1


# -- cancel --------------------------------------------------------------------------------


async def _start_stream(harness: Harness, agent: Any, task: str = "TASK") -> Any:
    engine = harness.engine
    assert engine is not None
    await harness.coordinator.register("root", "Root Agent", parent_id=None)
    session = harness.session("root")
    await session.add_items([{"role": "user", "content": task}])
    context = harness.context("root")
    return (
        engine.run_streamed(
            agent,
            input=[],
            run_config=RunConfig(),
            context=context,
            max_turns=5,
            session=session,
            hooks=None,
        ),
        context,
        session,
    )


async def test_immediate_cancel_interrupts_and_the_session_stays_usable(
    harness: Harness,
) -> None:
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            {"op": "assistant", "id": "msg_1", "content": [{"type": "text", "text": "partial"}]},
            {"op": "wait_interrupt"},
            *_turn_start(),
            {"op": "assistant", "id": "msg_2", "content": [{"type": "text", "text": "again"}]},
            {"op": "result"},
        ]
    )
    agent = _agent([])
    stream, context, session = await _start_stream(harness, agent)

    def on_event(event: Any) -> None:
        if getattr(event, "name", None) == "message_output_created":
            stream.cancel("immediate")

    await _drain(stream, on_event)
    assert len(harness.lines("control_request", "interrupt")) == 1
    worker = harness.engine._workers["root"]  # type: ignore[union-attr]
    pid = worker.process.pid

    await session.add_items([{"role": "user", "content": "hello again"}])
    second = harness.engine.run_streamed(  # type: ignore[union-attr]
        agent,
        input=[],
        run_config=RunConfig(),
        context=context,
        max_turns=5,
        session=session,
        hooks=None,
    )
    await _drain(second)
    assert second.final_output == "done"
    assert worker.process.pid == pid
    assert harness.user_texts()[-1] == ["hello again"]
    await harness.engine.aclose()  # type: ignore[union-attr]


async def test_after_turn_cancel_ends_the_turn_after_the_tool_batch(
    harness: Harness,
) -> None:
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            {"op": "assistant", "id": "msg_1", "content": [_tool_use("toolu_1", "slow")]},
            {"op": "control", "requests": [_call("slow", "toolu_1", {"isError": False})]},
            {"op": "control", "requests": [_hook("toolu_1", {"continue": False})]},
            {"op": "result", "stop_reason": "tool_use"},
        ]
    )
    stream, _context, _session = await _start_stream(
        harness, _agent([_echo_tool("slow", delay=0.3)])
    )

    def on_event(event: Any) -> None:
        if getattr(event, "name", None) == "tool_called":
            stream.cancel("after_turn")

    events = await _drain(stream, on_event)

    names = [getattr(e, "name", None) for e in events if e.type == "run_item_stream_event"]
    assert names == ["tool_called", "tool_output"]
    assert harness.lines("control_request", "interrupt") == []
    await harness.engine.aclose()  # type: ignore[union-attr]


# -- usage ---------------------------------------------------------------------------------


async def test_usage_is_deduplicated_by_message_id(
    harness: Harness, report_state: ReportState, fixed_estimate: Callable[[float], None]
) -> None:
    fixed_estimate(0.0)
    first = {
        "input_tokens": 100,
        "cache_creation_input_tokens": 50,
        "cache_read_input_tokens": 1000,
        "output_tokens": 7,
    }
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            {
                "op": "assistant",
                "id": "msg_1",
                "usage": first,
                "content": [{"type": "text", "text": "a"}],
            },
            {
                "op": "assistant",
                "id": "msg_1",
                "usage": first,
                "content": [{"type": "text", "text": "b"}],
            },
            {
                "op": "assistant",
                "id": "msg_1",
                "usage": {**first, "output_tokens": 20},
                "content": [{"type": "text", "text": "c"}],
            },
            {
                "op": "assistant",
                "id": "msg_2",
                "usage": {"input_tokens": 10, "output_tokens": 3},
                "content": [{"type": "text", "text": "d"}],
            },
            {"op": "result"},
        ]
    )
    stream, context, _session = await _start_stream(harness, _agent([]))

    await _drain(stream)

    usage = report_state.get_total_llm_usage()
    assert usage["requests"] == 2
    assert usage["input_tokens"] == 1150 + 10
    assert usage["output_tokens"] == 20 + 3
    assert context[LLM_TURN_KEY] == 2
    assert stream.turns == 2
    await harness.engine.aclose()  # type: ignore[union-attr]


async def test_output_tokens_corrected_from_result_usage(
    harness: Harness, report_state: ReportState
) -> None:
    # The CLI's assistant lines carry message_start usage, whose output count is a
    # placeholder; the turn's real output total is only in result.usage.
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            {
                "op": "assistant",
                "id": "m1",
                "usage": {"input_tokens": 10, "output_tokens": 1},
                "content": [{"type": "text", "text": "a"}],
            },
            {
                "op": "assistant",
                "id": "m2",
                "usage": {"input_tokens": 12, "output_tokens": 2},
                "content": [{"type": "text", "text": "b"}],
            },
            {"op": "result", "usage": {"input_tokens": 22, "output_tokens": 900}},
        ]
    )
    stream, _context, _session = await _start_stream(harness, _agent([]))

    await _drain(stream)

    usage = report_state.get_total_llm_usage()
    assert usage["requests"] == 2
    assert usage["input_tokens"] == 22
    assert usage["output_tokens"] == 900
    await harness.engine.aclose()  # type: ignore[union-attr]


async def test_cost_reconciles_with_cumulative_total_cost(
    harness: Harness,
    report_state: ReportState,
    fixed_estimate: Callable[[float], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(context_budget, "_observed_context_windows", {})
    fixed_estimate(0.01)
    seen_mid_turn: list[float] = []
    model_usage = {
        "claude-haiku-4-5-20251001": {
            "inputTokens": 20,
            "outputTokens": 10,
            "costUSD": 0.05,
            "contextWindow": 200_000,
        }
    }
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            {"op": "assistant", "id": "m1", "content": [{"type": "text", "text": "a"}]},
            {"op": "assistant", "id": "m2", "content": [_tool_use("toolu_1", "probe")]},
            {"op": "control", "requests": [_call("probe", "toolu_1")]},
            {"op": "result", "total_cost_usd": 0.05, "modelUsage": model_usage},
            *_turn_start(),
            {"op": "assistant", "id": "m3", "content": [{"type": "text", "text": "b"}]},
            {"op": "result", "total_cost_usd": 0.08},
        ]
    )

    def probe(_ctx: Any, _raw: str) -> str:
        seen_mid_turn.append(report_state.get_total_llm_cost())
        return "ok"

    stream, context, session = await _start_stream(harness, _agent([_tool("probe", probe)]))
    await _drain(stream)

    assert seen_mid_turn == [pytest.approx(0.02)]
    assert report_state.get_total_llm_cost() == pytest.approx(0.05)
    assert context_budget.context_window("claude-code/haiku") == 200_000

    await session.add_items([{"role": "user", "content": "more"}])
    second = harness.engine.run_streamed(  # type: ignore[union-attr]
        _agent([]),
        input=[],
        run_config=RunConfig(),
        context=context,
        max_turns=5,
        session=session,
        hooks=None,
    )
    await _drain(second)
    assert report_state.get_total_llm_cost() == pytest.approx(0.08)
    await harness.engine.aclose()  # type: ignore[union-attr]


# -- mirror delivery -----------------------------------------------------------------------


async def test_items_written_during_a_tool_call_are_not_sent_twice(
    harness: Harness,
) -> None:
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            {"op": "assistant", "id": "m1", "content": [_tool_use("toolu_1", "inbox")]},
            {
                "op": "control",
                "requests": [
                    _call(
                        "inbox",
                        "toolu_1",
                        {
                            "content": [
                                {"type": "text", "text": "read"},
                                {"type": "text", "text": "[Message from peer] hi"},
                            ]
                        },
                    )
                ],
            },
            {"op": "result"},
            *_turn_start(),
            {"op": "result"},
        ]
    )
    holder: dict[str, Any] = {}

    async def inbox(_ctx: Any, _raw: str) -> str:
        await holder["session"].add_items([{"role": "user", "content": "[Message from peer] hi"}])
        return "read"

    stream, context, session = await _start_stream(harness, _agent([_tool("inbox", inbox)]))
    holder["session"] = session
    await _drain(stream)
    await session.add_items([{"role": "user", "content": "later"}])
    second = harness.engine.run_streamed(  # type: ignore[union-attr]
        _agent([]),
        input=[],
        run_config=RunConfig(),
        context=context,
        max_turns=5,
        session=session,
        hooks=None,
    )
    await _drain(second)

    assert harness.user_texts() == [["TASK"], ["later"]]
    await harness.engine.aclose()  # type: ignore[union-attr]


async def test_mirror_only_inlines_writes_of_its_own_agent(tmp_path: Path) -> None:
    db = tmp_path / "agents.db"
    parent = MirrorSession("parent", db)
    child = MirrorSession("child", db)
    # A child's task is created inside its parent's create_agent call and inherits the
    # parent's context: its opening input must still be delivered by its own cycle.
    with bridged_tool_call(parent):
        await child.add_items([{"role": "user", "content": "child task"}])
        await parent.add_items([{"role": "user", "content": "inline"}])
    await parent.add_items([{"role": "user", "content": "next"}])

    assert [i["content"] for i in await child.take_pending()] == ["child task"]
    assert [i["content"] for i in await parent.take_pending()] == ["next"]
    assert await parent.take_pending() == []
    reopened = MirrorSession("parent", db)
    assert await reopened.take_pending() == []
    assert await reopened.delivered_watermark() > 0
