"""Tests for bounding how many sub-agents work at once."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents import RunConfig
from agents.tool_context import ToolContext

from strix.config.settings import RuntimeSettings
from strix.core import execution
from strix.core.agent_slots import AgentSlots
from strix.core.agents import AgentCoordinator
from strix.core.hooks import ReportUsageHooks
from strix.core.sessions import open_agent_session
from strix.tools.agents_graph.tools import create_agent, view_agent_graph, wait_for_agents


if TYPE_CHECKING:
    from pathlib import Path


async def _settle() -> None:
    for _ in range(5):
        await asyncio.sleep(0)


async def _call(tool: Any, context: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    ctx = ToolContext(
        context=context, tool_name=tool.name, tool_call_id="call-1", tool_arguments="{}"
    )
    return cast("dict[str, Any]", json.loads(await tool.on_invoke_tool(ctx, json.dumps(args))))


def test_limits_are_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STRIX_MAX_ACTIVE_AGENTS", raising=False)
    monkeypatch.delenv("STRIX_MAX_QUEUED_AGENTS", raising=False)
    settings = RuntimeSettings()
    assert (settings.max_active_agents, settings.max_queued_agents) == (0, 0)


@pytest.mark.asyncio
async def test_without_a_limit_nobody_waits() -> None:
    slots = AgentSlots()
    assert all([await slots.acquire(f"agent-{n}") for n in range(50)])
    assert slots.queued() == []
    assert not slots.queue_full


@pytest.mark.asyncio
async def test_queued_agents_start_in_order_as_slots_free_up() -> None:
    slots = AgentSlots(2)
    await slots.acquire("a")
    await slots.acquire("b")
    waiting = [asyncio.create_task(slots.acquire(name)) for name in ("c", "d")]
    await _settle()
    assert slots.queued() == ["c", "d"]

    slots.release("a")
    await _settle()
    assert (slots.active, slots.queued()) == (2, ["d"])

    slots.release("b")
    assert await asyncio.gather(*waiting) == [True, True]


@pytest.mark.asyncio
async def test_a_returning_agent_goes_first_then_nested_then_new() -> None:
    slots = AgentSlots(1)
    await slots.acquire("parent")
    slots.release("parent")
    await slots.acquire("holder")
    started: list[str] = []

    async def _work(name: str, *, nested: bool = False) -> None:
        await slots.acquire(name, nested=nested)
        started.append(name)
        slots.release(name)

    tasks = [asyncio.create_task(_work("new"))]
    await _settle()
    tasks.append(asyncio.create_task(_work("nested", nested=True)))
    await _settle()
    tasks.append(asyncio.create_task(_work("parent")))
    await _settle()

    slots.release("holder")
    await asyncio.gather(*tasks)
    assert started == ["parent", "nested", "new"]


@pytest.mark.asyncio
async def test_a_withdrawn_agent_never_starts() -> None:
    slots = AgentSlots(1)
    await slots.acquire("a")
    waiting = asyncio.create_task(slots.acquire("b"))
    await _settle()

    slots.withdraw("b")

    assert await waiting is False
    assert slots.queued() == []
    assert await slots.acquire("b") is False


@pytest.mark.asyncio
async def test_cancelling_a_waiter_right_after_its_grant_frees_the_slot() -> None:
    slots = AgentSlots(1)
    await slots.acquire("a")
    waiting = asyncio.create_task(slots.acquire("b"))
    await _settle()

    slots.release("a")
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting

    assert slots.active == 0
    assert await slots.acquire("c") is True


@pytest.mark.asyncio
async def test_waiting_for_agents_gives_the_slot_back_until_the_next_turn() -> None:
    coordinator = AgentCoordinator()
    coordinator.agent_slots.limit = 1
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("parent", "Recon", parent_id="root")
    await coordinator.register("child", "Validator", parent_id="parent")
    await coordinator.agent_slots.acquire("parent")
    context = {"coordinator": coordinator, "agent_id": "parent", "parent_id": "root"}

    waiting = asyncio.create_task(_call(wait_for_agents, context, {"timeout_seconds": 5}))
    assert await asyncio.wait_for(coordinator.agent_slots.acquire("child"), 2)
    await coordinator.send("parent", {"from": "child", "content": "done"})
    await waiting

    run_context: Any = ToolContext(
        context=context, tool_name="", tool_call_id="", tool_arguments="{}"
    )
    hooks = ReportUsageHooks(model="test")
    turn = asyncio.create_task(hooks._take_agent_slot(run_context))
    await _settle()
    assert not turn.done()
    coordinator.agent_slots.release("child")
    await asyncio.wait_for(turn, 2)
    assert coordinator.agent_slots.active == 1


@pytest.mark.asyncio
async def test_root_is_refused_when_the_queue_is_full_and_sees_who_is_queued() -> None:
    coordinator = AgentCoordinator()
    coordinator.agent_slots.limit = 1
    coordinator.agent_slots.max_queued = 1
    await coordinator.register("root", "strix", parent_id=None)
    tasks: list[asyncio.Task[bool]] = []

    async def _spawn(**kwargs: Any) -> dict[str, Any]:
        child_id = f"child-{len(tasks)}"
        await coordinator.register(child_id, kwargs["name"], parent_id="root")
        tasks.append(asyncio.create_task(coordinator.agent_slots.acquire(child_id)))
        return {"success": True, "agent_id": child_id, "message": "started"}

    context = {"coordinator": coordinator, "agent_id": "root", "parent_id": None}
    context["spawn_child_agent"] = _spawn
    args = {"task": "look", "inherit_context": False, "skills": []}

    first = await _call(create_agent, context, {"name": "One", **args})
    second = await _call(create_agent, context, {"name": "Two", **args})
    third = await _call(create_agent, context, {"name": "Three", **args})

    assert first["message"] == "started"
    assert "is queued" in second["message"]
    assert third["success"] is False
    assert "wait_for_agents" in third["error"]
    assert len(tasks) == 2
    assert "queued, not started" in json.dumps(await _call(view_agent_graph, context, {}))
    tasks[1].cancel()


@pytest.mark.asyncio
async def test_children_run_to_completion_within_the_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = AgentCoordinator()
    coordinator.agent_slots.limit = 2
    await coordinator.register("root", "strix", parent_id=None)
    running: set[str] = set()
    peak = 0
    finished: list[str] = []

    async def _loop(**kwargs: Any) -> None:
        nonlocal peak
        agent_id = kwargs["agent_id"]
        running.add(agent_id)
        peak = max(peak, len(running))
        await asyncio.sleep(0.01)
        running.discard(agent_id)
        finished.append(agent_id)
        await coordinator.set_status(agent_id, "completed")

    monkeypatch.setattr(execution, "run_agent_loop", _loop)
    sessions: list[Any] = []
    database = tmp_path / "agents.db"
    children = [
        await execution.spawn_child_agent(
            coordinator=coordinator,
            factory=lambda **_: object(),
            agents_db_path=database,
            sessions_to_close=sessions,
            run_config=RunConfig(),
            max_turns=5,
            interactive=False,
            parent_ctx={"coordinator": coordinator, "agent_id": "root", "parent_id": None},
            name=f"Agent {n}",
            task=f"task {n}",
            skills=[],
            parent_history=[],
        )
        for n in range(5)
    ]
    await _settle()

    # A queued child already has its task on disk, so an interrupted scan can resume it.
    last = open_agent_session(children[-1]["agent_id"], database)
    assert "task 4" in json.dumps(await last.get_items())
    last.close()

    async with asyncio.timeout(5):
        while len(finished) < 5:
            await asyncio.sleep(0.01)
    assert peak == 2
    assert finished == [child["agent_id"] for child in children]
    assert coordinator.agent_slots.active == 0
    for session in sessions:
        session.close()
