"""Non-interactive peer messages interrupt a working target and reach its next cycle."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, cast
from unittest.mock import MagicMock

import pytest
from agents import Agent, RunConfig
from agents.exceptions import MaxTurnsExceeded
from agents.memory import SQLiteSession
from agents.models.interface import Model
from agents.tool import FunctionTool
from agents.tool_context import ToolContext
from openai.types.responses import (
    Response,
    ResponseCompletedEvent,
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)

from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.tools.agents_graph.tools import send_message_to_agent


if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path


def _response(index: int, output: Any) -> Response:
    return Response(
        id=f"response-{index}",
        created_at=0,
        model="fixture",
        object="response",
        output=[output],
        parallel_tool_calls=False,
        tool_choice="auto",
        tools=[],
    )


def _tool_call(index: int) -> ResponseFunctionToolCall:
    return ResponseFunctionToolCall(
        type="function_call", name="work", call_id=f"work-{index}", arguments="{}"
    )


def _final_message(index: int, text: str = "done") -> ResponseOutputMessage:
    return ResponseOutputMessage(
        id=f"message-{index}",
        type="message",
        role="assistant",
        status="completed",
        content=[ResponseOutputText(type="output_text", text=text, annotations=[])],
    )


def _model(inputs: list[Any], respond: Any) -> MagicMock:
    model = MagicMock(spec=Model)

    async def stream_response(*args: Any, **_kwargs: Any) -> AsyncIterator[ResponseCompletedEvent]:
        inputs.append(args[1])
        index = len(inputs)
        output = await respond(index)
        yield ResponseCompletedEvent(
            type="response.completed", response=_response(index, output), sequence_number=1
        )

    model.stream_response = stream_response
    return model


async def _send_message(coordinator: AgentCoordinator, target: str, content: str) -> dict[str, Any]:
    ctx = ToolContext(
        context={"coordinator": coordinator, "agent_id": "root"},
        tool_name=send_message_to_agent.name,
        tool_call_id="send-1",
        tool_arguments="{}",
    )
    raw = await send_message_to_agent.on_invoke_tool(
        ctx,
        json.dumps({"target_agent_id": target, "message": content, "message_type": "instruction"}),
    )
    return cast("dict[str, Any]", json.loads(raw))


@pytest.mark.asyncio
async def test_working_noninteractive_agent_is_cancelled_after_turn_and_sees_message(
    tmp_path: Path,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", parent_id=None)
    await coordinator.register("child", "Child", parent_id="root")
    session = SQLiteSession("child", tmp_path / "agents.db")
    await session.add_items([{"role": "user", "content": "Investigate the target"}])
    await coordinator.attach_runtime(
        "child", session=session, interrupt_on_message=False, resumable=False
    )

    async def work(_ctx: Any, _args: Any) -> str:
        result = await _send_message(coordinator, "child", "wrap up and file findings")
        assert result["delivery_status"] == "delivered"
        return "worked"

    tool = FunctionTool(
        name="work",
        description="Fixture work",
        params_json_schema={"type": "object", "properties": {}, "additionalProperties": False},
        on_invoke_tool=work,
    )
    inputs: list[Any] = []

    async def respond(index: int) -> Any:
        if index == 1:
            return _tool_call(index)
        await coordinator.set_status("child", "completed")
        return _final_message(index)

    agent = Agent(name="Child", model=_model(inputs, respond), tools=[tool])
    try:
        await execution._run_until_lifecycle(
            agent,
            coordinator,
            "child",
            initial_input=[],
            run_config=RunConfig(tracing_disabled=True),
            context={"coordinator": coordinator, "agent_id": "child", "parent_id": "root"},
            max_turns=5,
            session=session,
            interactive=False,
            event_sink=None,
            hooks=None,
        )

        assert coordinator.statuses["child"] == "completed"
        assert coordinator.pending_counts.get("child", 0) == 0
        assert len(inputs) == 2
        assert "wrap up and file findings" not in str(inputs[0])
        assert "wrap up and file findings" in str(inputs[1])
        stored = cast("list[dict[str, Any]]", await session.get_items())
        assert any(
            item.get("role") == "user" and "wrap up and file findings" in str(item.get("content"))
            for item in stored
        )
    finally:
        session.close()


@pytest.mark.asyncio
async def test_turn_count_carries_over_after_message_restart(tmp_path: Path) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", parent_id=None)
    await coordinator.register("child", "Child", parent_id="root")
    session = SQLiteSession("child", tmp_path / "agents.db")
    await session.add_items([{"role": "user", "content": "Investigate the target"}])
    await coordinator.attach_runtime(
        "child", session=session, interrupt_on_message=False, resumable=False
    )
    calls = 0

    async def work(_ctx: Any, _args: Any) -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            await _send_message(coordinator, "child", "wrap up now")
        return "worked"

    tool = FunctionTool(
        name="work",
        description="Fixture work",
        params_json_schema={"type": "object", "properties": {}, "additionalProperties": False},
        on_invoke_tool=work,
    )
    inputs: list[Any] = []

    async def respond(index: int) -> Any:
        return _tool_call(index)

    agent = Agent(name="Child", model=_model(inputs, respond), tools=[tool])
    try:
        with pytest.raises(MaxTurnsExceeded):
            await execution._run_until_lifecycle(
                agent,
                coordinator,
                "child",
                initial_input=[],
                run_config=RunConfig(tracing_disabled=True),
                context={"coordinator": coordinator, "agent_id": "child", "parent_id": "root"},
                max_turns=2,
                session=session,
                interactive=False,
                event_sink=None,
                hooks=None,
            )

        assert len(inputs) == 2
        assert coordinator.statuses["child"] == "stopped"
        assert "wrap up now" in str(inputs[1])
        stored = cast("list[dict[str, Any]]", await session.get_items())
        assert any("wrap up now" in str(item.get("content")) for item in stored)
    finally:
        session.close()


@pytest.mark.asyncio
async def test_message_queued_with_no_stream_is_consumed_before_next_run(tmp_path: Path) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", parent_id=None)
    await coordinator.register("child", "Child", parent_id="root")
    session = SQLiteSession("child", tmp_path / "agents.db")
    await session.add_items([{"role": "user", "content": "Investigate"}])
    await coordinator.attach_runtime(
        "child", session=session, interrupt_on_message=False, resumable=False
    )
    assert await coordinator.send(
        "child", {"from": "root", "type": "instruction", "content": "queued while idle"}
    )
    inputs: list[Any] = []

    async def respond(index: int) -> Any:
        await coordinator.set_status("child", "completed")
        return _final_message(index)

    agent = Agent(name="Child", model=_model(inputs, respond))
    try:
        result = await execution._run_cycle(
            agent,
            coordinator,
            "child",
            input_data=[],
            run_config=RunConfig(tracing_disabled=True),
            context={"coordinator": coordinator, "agent_id": "child", "parent_id": "root"},
            max_turns=5,
            session=session,
            interactive=False,
            event_sink=None,
            hooks=None,
        )

        assert result is not None
        assert "queued while idle" in str(inputs[0])
        assert coordinator.pending_counts["child"] == 0
    finally:
        session.close()


@pytest.mark.asyncio
async def test_send_to_waiting_target_does_not_cancel_stream() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", parent_id=None)
    await coordinator.register("child", "Child", parent_id="root")
    await coordinator.attach_runtime("child", interrupt_on_message=False, resumable=False)
    await coordinator.set_status("child", "waiting")
    stream = MagicMock()
    await coordinator.attach_stream("child", stream)

    assert await coordinator.send(
        "child", {"from": "root", "type": "instruction", "content": "hello"}
    )

    stream.cancel.assert_not_called()
    assert coordinator.pending_counts["child"] == 1


@pytest.mark.asyncio
async def test_send_without_stream_cancels_after_turn_when_stream_attaches() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", parent_id=None)
    await coordinator.register("child", "Child", parent_id="root")
    await coordinator.attach_runtime("child", interrupt_on_message=False, resumable=False)
    assert await coordinator.send(
        "child", {"from": "root", "type": "instruction", "content": "hello"}
    )
    stream = MagicMock()
    await coordinator.attach_stream("child", stream)

    stream.cancel.assert_called_once_with(mode="after_turn")


@pytest.mark.asyncio
async def test_noninteractive_completion_report_does_not_cancel_working_parent() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", parent_id=None)
    await coordinator.register("child", "Child", parent_id="root")
    await coordinator.attach_runtime("root", interrupt_on_message=False, resumable=False)
    stream = MagicMock()
    await coordinator.attach_stream("root", stream)

    assert await coordinator.send(
        "root", {"from": "child", "type": "completion", "content": "done"}
    )

    stream.cancel.assert_not_called()
    assert coordinator.pending_counts["root"] == 1


@pytest.mark.asyncio
async def test_interactive_send_to_working_target_still_cancels_immediately() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", parent_id=None)
    await coordinator.register("child", "Child", parent_id="root")
    await coordinator.attach_runtime("child", interrupt_on_message=True, resumable=True)
    stream = MagicMock()
    await coordinator.attach_stream("child", stream)

    assert await coordinator.send(
        "child", {"from": "root", "type": "instruction", "content": "hello"}
    )

    stream.cancel.assert_called_once_with(mode="immediate")
