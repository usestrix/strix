"""Claude Code events and mirror as the TUI and viewer see them (design §6.1, §6.2, WP4)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from agents import RunConfig
from agents.tool import ToolOutputImage

from strix.core.engine import ENGINE_KEY
from strix.core.execution import _structured_provider_refusal, run_agent_loop
from strix.interface.tui.live_view import TuiLiveView
from strix.llm.claude_code.events import EventAdapter, bare_tool_name, user_content_blocks
from strix.llm.claude_code.tool_bridge import ToolCallRecord
from tests.test_claude_code_engine import (
    START,
    Harness,
    _agent,
    _call,
    _finish_tool,
    _finish_turn,
    _hook,
    _tool,
    _turn_start,
    harness,
    report_state,
)


__all__ = ["harness", "report_state"]  # fixtures shared with the engine tests

_PNG_URL = "data:image/png;base64,iVBORw0KGgo="


def _record(call_id: str, name: str, output: Any) -> ToolCallRecord:
    return ToolCallRecord(
        call_id=call_id,
        name=name,
        arguments="{}",
        output=output,
        content=[],
        is_error=False,
        executed=True,
        started_at=datetime.now(UTC),
        duration_ms=1,
    )


def _transcript(view: TuiLiveView, agent_id: str) -> list[tuple[Any, ...]]:
    rows: list[tuple[Any, ...]] = []
    for event in view.events_for_agent(agent_id):
        data = event["data"]
        if event["type"] == "chat":
            rows.append(("chat", data["role"], data["content"]))
        else:
            rows.append(
                ("tool", data["tool_name"], data["args"], data.get("result"), data["status"])
            )
    return rows


class _Agent:
    name = "Root Agent"


def test_adapter_events_render_as_bubbles_and_tool_cards() -> None:
    adapter = EventAdapter(_Agent())
    view = TuiLiveView()
    for text in ("Check", "ing"):
        view.ingest_sdk_event("a", adapter.text_delta(text))
    assert _transcript(view, "a") == [("chat", "assistant", "Checking")]
    assert view.events[0]["data"]["metadata"]["streaming"] is True

    message = adapter.message("Checking the login form.")
    view.ingest_sdk_event("a", adapter.created(message))
    call = adapter.tool_call("toolu_1", "mcp__strix__exec_command", {"cmd": "id"})
    view.ingest_sdk_event("a", adapter.created(call))
    output = adapter.tool_output(_record("toolu_1", "exec_command", "uid=0(root)"))
    view.ingest_sdk_event("a", adapter.created(output))
    image = adapter.tool_output(
        _record("toolu_1b", "view_image", ToolOutputImage(image_url=_PNG_URL))
    )
    view.ingest_sdk_event(
        "a", adapter.created(adapter.tool_call("toolu_1b", "mcp__strix__view_image", {}))
    )
    view.ingest_sdk_event("a", adapter.created(image))

    assert _transcript(view, "a") == [
        ("chat", "assistant", "Checking the login form."),
        ("tool", "exec_command", {"cmd": "id"}, "uid=0(root)", "completed"),
        ("tool", "view_image", {}, {"type": "image", "image_url": _PNG_URL}, "completed"),
    ]
    assert view.events[0]["data"]["metadata"]["streaming"] is False
    # The mirror form is the SDK's replay form.
    assert adapter.mirror_item(call) == {
        "arguments": '{"cmd": "id"}',
        "call_id": "toolu_1",
        "name": "exec_command",
        "type": "function_call",
        "status": "completed",
    }
    [image_part] = adapter.mirror_item(image)["output"]
    assert (image_part["type"], image_part["image_url"]) == ("input_image", _PNG_URL)


def test_refusal_item_is_a_structured_refusal() -> None:
    adapter = EventAdapter(_Agent())

    result = type("Result", (), {})()
    result.new_items = [adapter.refusal("I can't help with that.")]

    assert _structured_provider_refusal(result) == "I can't help with that."


def test_names_and_user_blocks() -> None:
    assert bare_tool_name("mcp__strix__finish_scan") == "finish_scan"
    assert bare_tool_name("think") == "think"
    item = {
        "role": "user",
        "content": [
            {"type": "input_text", "text": "look"},
            {"type": "input_image", "image_url": _PNG_URL},
        ],
    }
    assert user_content_blocks(item) == [
        {"type": "text", "text": "look"},
        {
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="},
        },
    ]
    assert user_content_blocks({"role": "user", "content": "plain"}) == [
        {"type": "text", "text": "plain"}
    ]


async def test_live_events_and_hydrated_mirror_show_the_same_transcript(
    harness: Harness,
) -> None:
    delta = {
        "op": "emit",
        "message": {
            "type": "stream_event",
            "parent_tool_use_id": None,
            "session_id": "$SESSION",
            "event": {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": "Looking"},
            },
        },
    }
    tool_use = {"type": "tool_use", "id": "toolu_1", "name": "mcp__strix__exec_command"}
    harness.engine_for(
        [
            *START,
            *_turn_start(),
            delta,
            {
                "op": "assistant",
                "id": "m1",
                "content": [{"type": "text", "text": "Looking around."}],
            },
            {"op": "assistant", "id": "m1", "content": [{**tool_use, "input": {"cmd": "id"}}]},
            {"op": "control", "requests": [_call("exec_command", "toolu_1")]},
            {"op": "control", "requests": [_hook("toolu_1", {})]},
            {
                "op": "assistant",
                "id": "m2",
                "content": [
                    {"type": "tool_use", "id": "toolu_2", "name": "mcp__strix__shot", "input": {}}
                ],
            },
            {"op": "control", "requests": [_call("shot", "toolu_2")]},
            {"op": "control", "requests": [_hook("toolu_2", {})]},
            *_finish_turn("m3")[2:],
        ]
    )
    coordinator = harness.coordinator
    await coordinator.register("root", "Root Agent", parent_id=None)
    tools = [
        _tool("exec_command", lambda _c, _r: "uid=0(root)"),
        _tool("shot", lambda _c, _r: ToolOutputImage(image_url=_PNG_URL)),
        _finish_tool(coordinator),
    ]
    live = TuiLiveView()

    await run_agent_loop(
        agent=_agent(tools),
        initial_input="TASK",
        run_config=RunConfig(),
        context={**harness.context("root"), ENGINE_KEY: harness.engine},
        max_turns=5,
        coordinator=coordinator,
        agent_id="root",
        interactive=False,
        session=harness.session("root"),
        event_sink=live.ingest_sdk_event,
    )

    expected = [
        ("chat", "assistant", "Looking around."),
        ("tool", "exec_command", {"cmd": "id"}, "uid=0(root)", "completed"),
        ("tool", "shot", {}, {"type": "image", "image_url": _PNG_URL}, "completed"),
        ("tool", "finish_scan", {}, {"success": True, "scan_completed": True}, "completed"),
    ]
    assert _transcript(live, "root") == expected

    (harness.state_dir / "agents.json").write_text(
        json.dumps({"statuses": {"root": "completed"}, "names": {"root": "Root Agent"}})
    )
    hydrated = TuiLiveView()
    hydrated.hydrate_from_run_dir(harness.tmp_path)
    assert _transcript(hydrated, "root") == expected
