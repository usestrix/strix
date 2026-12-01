"""The Claude Code MCP tool bridge: schemas, execution and lifecycle parity with the SDK path."""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import Mock, patch

import pytest
from agents import function_tool
from agents.models.chatcmpl_converter import Converter
from agents.sandbox.runtime_agent_preparation import clone_capabilities
from agents.tool import FunctionTool, ToolOutputImage

from strix.agents import factory
from strix.config.settings import ActionApprovalSettings
from strix.core.action_approvals import ActionApprovalGuard, LlmJudge
from strix.core.agents import AgentCoordinator
from strix.llm.claude_code import tool_bridge
from strix.llm.claude_code.tool_bridge import (
    TOOL_USE_ID_META_KEY,
    CycleState,
    StrixMcpBridge,
    ToolCallRecord,
    note_session_items,
)
from strix.tools import output_store
from strix.tools.agents_graph.tools import wait_for_agents
from strix.tools.wait_for_user.tool import wait_for_user


_PNG = "iVBORw0KGgo="


def _session(pty: bool = True) -> Mock:
    session = Mock()
    session.supports_pty.return_value = pty
    return session


def _sdk_tools(agent: Any, session: Any) -> list[FunctionTool]:
    """The tool list the SDK runner prepares for a sandbox run (runtime.py + preparation)."""
    capabilities = clone_capabilities(agent.capabilities)
    for capability in capabilities:
        capability.bind(session)
        capability.bind_run_as(None)
    tools = [*agent.tools, *(t for c in capabilities for t in c.tools())]
    assert all(isinstance(t, FunctionTool) for t in tools)
    return [t for t in tools if t.is_enabled is True]


def _bridge(tools: list[FunctionTool], context: dict[str, Any] | None = None, **kw: Any) -> Any:
    return StrixMcpBridge(agent=None, context=context or {}, tools=tools, **kw)


async def _rpc(bridge: StrixMcpBridge, method: str, params: dict[str, Any] | None = None) -> Any:
    message: dict[str, Any] = {"jsonrpc": "2.0", "id": 7, "method": method}
    if params is not None:
        message["params"] = params
    reply = await bridge.handle("strix", message)
    assert reply["id"] == 7
    return reply["result"]


async def _call(
    bridge: StrixMcpBridge, name: str, arguments: dict[str, Any] | None = None, call_id: str = "t1"
) -> dict[str, Any]:
    return dict(
        await _rpc(
            bridge,
            "tools/call",
            {"name": name, "arguments": arguments or {}, "_meta": {TOOL_USE_ID_META_KEY: call_id}},
        )
    )


def _tool(name: str, result: Any) -> FunctionTool:
    async def invoke(_ctx: Any, _raw: str) -> Any:
        return result

    return FunctionTool(
        name=name,
        description=name,
        params_json_schema={"type": "object", "properties": {}},
        on_invoke_tool=invoke,
        strict_json_schema=False,
    )


@function_tool
def pro_extra_tool(target: str, depth: int = 1) -> str:
    """A tool registered by an extension.

    Args:
        target: What to look at.
        depth: How deep.
    """
    return f"{target}:{depth}"


@pytest.fixture
def registered_extra_tool() -> Any:
    before = list(factory._EXTRA_TOOLS)
    factory.register_agent_tools(pro_extra_tool)
    yield pro_extra_tool
    factory._EXTRA_TOOLS[:] = before


# -- schema exactness -------------------------------------------------------------------


_VARIANTS: dict[str, dict[str, Any]] = {
    "root": {"is_root": True},
    "child": {"is_root": False},
    "interactive": {"is_root": True, "interactive": True},
    "no_proxy": {"is_root": True, "proxy_tools": False},
    "no_coverage": {"is_root": True, "coverage_tools": False},
    "child_no_images": {"is_root": False, "supports_images": False},
}


@pytest.mark.asyncio
@pytest.mark.parametrize("variant", list(_VARIANTS))
@pytest.mark.parametrize("pty", [True, False])
async def test_tools_list_is_exactly_the_sdk_tool_set(variant: str, pty: bool) -> None:
    kwargs = {**_VARIANTS[variant], "strict_tool_schemas": False, "chat_completions_tools": True}
    agent = factory.build_strix_agent(**kwargs)
    session = _session(pty)
    expected = _sdk_tools(factory.build_strix_agent(**kwargs), session)

    tools = factory.materialize_agent_tools(agent, session)
    listed = await _rpc(_bridge(tools), "tools/list")

    assert [t["name"] for t in listed["tools"]] == [t.name for t in expected]
    for entry, sdk_tool in zip(listed["tools"], expected, strict=True):
        openai_form = Converter.tool_to_openai(sdk_tool)["function"]
        assert entry["description"] == sdk_tool.description == openai_form["description"]
        assert entry["inputSchema"] == sdk_tool.params_json_schema == openai_form["parameters"]
        assert json.dumps(entry["inputSchema"]) == json.dumps(sdk_tool.params_json_schema)
        assert entry["_meta"]["anthropic/alwaysLoad"] is True
        assert entry["_meta"]["anthropic/maxResultSizeChars"] > 0

    names = [t["name"] for t in listed["tools"]]
    assert ("finish_scan" in names) is _VARIANTS[variant]["is_root"]
    assert ("agent_finish" in names) is not _VARIANTS[variant]["is_root"]
    assert ("wait_for_user" in names) is bool(_VARIANTS[variant].get("interactive"))
    assert ("list_requests" in names) is _VARIANTS[variant].get("proxy_tools", True)
    assert ("record_coverage" in names) is _VARIANTS[variant].get("coverage_tools", True)
    assert ("view_image" in names) is _VARIANTS[variant].get("supports_images", True)
    assert ("write_stdin" in names) is pty
    assert {"exec_command", "apply_patch"} <= set(names)
    assert all(not t.strict_json_schema for t in tools)


@pytest.mark.asyncio
async def test_tools_list_includes_registered_extension_tools(registered_extra_tool: Any) -> None:
    for is_root in (True, False):
        agent = factory.build_strix_agent(
            is_root=is_root, strict_tool_schemas=False, chat_completions_tools=True
        )
        bridge = _bridge(factory.materialize_agent_tools(agent, _session()))
        listed = await _rpc(bridge, "tools/list")
        entry = next(t for t in listed["tools"] if t["name"] == "pro_extra_tool")
        assert entry["inputSchema"] == registered_extra_tool.params_json_schema
        assert entry["description"] == registered_extra_tool.description


def test_materialize_rejects_responses_custom_tools() -> None:
    agent = factory.build_strix_agent(is_root=True, chat_completions_tools=False)
    with pytest.raises(TypeError, match="chat_completions_tools=True"):
        factory.materialize_agent_tools(agent, _session())


def test_materialize_leaves_the_agent_unbound() -> None:
    agent = factory.build_strix_agent(is_root=True, chat_completions_tools=True)
    before = list(agent.tools)
    factory.materialize_agent_tools(agent, _session())
    assert agent.tools == before
    assert all(capability.session is None for capability in agent.capabilities)


def test_public_lifecycle_helpers_keep_private_aliases() -> None:
    assert factory._lifecycle_tool_completed is factory.lifecycle_tool_completed
    assert factory._wait_tool_parked is factory.wait_tool_parked


# -- JSON-RPC -------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_initialize_ping_notifications_and_unknown_methods() -> None:
    bridge = _bridge([])
    init = await _rpc(bridge, "initialize", {"protocolVersion": "2025-06-18"})
    assert init["protocolVersion"] == "2025-06-18"
    assert init["capabilities"] == {"tools": {"listChanged": False}}
    assert init["serverInfo"]["name"] == "strix"
    assert (await _rpc(bridge, "initialize", {"protocolVersion": "1999-01-01"}))[
        "protocolVersion"
    ] == "2025-11-25"
    assert await _rpc(bridge, "ping") == {}

    note = await bridge.handle("strix", {"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert note == {"jsonrpc": "2.0", "result": {}}

    unknown = await bridge.handle("strix", {"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
    assert unknown["error"]["code"] == -32601
    wrong_server = await bridge.handle("other", {"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert wrong_server["error"]["code"] == -32602
    malformed = await bridge.handle("strix", {"jsonrpc": "2.0", "id": 3})
    assert malformed["error"]["code"] == -32600


# -- tools/call -----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_call_id_and_tool_context_come_from_the_request() -> None:
    seen: dict[str, Any] = {}

    async def invoke(ctx: Any, raw: str) -> str:
        seen.update(
            call_id=ctx.tool_call_id,
            name=ctx.tool_name,
            raw=raw,
            args=ctx.tool_arguments,
            context=ctx.context,
            turn_input=ctx.turn_input,
        )
        return "ok"

    tool = FunctionTool(name="probe", description="", params_json_schema={}, on_invoke_tool=invoke)
    mirror = Mock()

    async def turn_input() -> list[Any]:
        return [{"role": "user", "content": "hi"}]

    mirror.turn_input = turn_input
    context = {"agent_id": "a1"}
    bridge = _bridge([tool], context, mirror=mirror)
    result = await _call(bridge, "probe", {"x": "é"}, call_id="toolu_123")

    assert result == {"content": [{"type": "text", "text": "ok"}], "isError": False}
    assert seen["call_id"] == "toolu_123"
    assert seen["name"] == "probe"
    assert json.loads(seen["raw"]) == {"x": "é"} and seen["raw"] == seen["args"]
    assert seen["context"] is context
    assert seen["turn_input"] == [{"role": "user", "content": "hi"}]


@pytest.mark.asyncio
async def test_unknown_tool_is_an_error_result() -> None:
    result = await _call(_bridge([_tool("a", "x")]), "nope")
    assert result["isError"] is True
    assert result["content"] == [{"type": "text", "text": "Tool 'nope' not found."}]


@pytest.mark.asyncio
async def test_disabled_tool_is_neither_listed_nor_callable() -> None:
    tool = _tool("hidden", "x")
    tool.is_enabled = False
    bridge = _bridge([tool])
    assert (await _rpc(bridge, "tools/list"))["tools"] == []
    assert (await _call(bridge, "hidden"))["isError"] is True


@pytest.mark.asyncio
async def test_tool_exception_becomes_sdk_error_text() -> None:
    async def invoke(_ctx: Any, _raw: str) -> str:
        raise RuntimeError("boom")

    tool = FunctionTool(name="bad", description="", params_json_schema={}, on_invoke_tool=invoke)
    result = await _call(_bridge([tool]), "bad")
    assert result["isError"] is False
    assert "boom" in result["content"][0]["text"]


@pytest.mark.asyncio
async def test_output_conversion() -> None:
    tools = [
        _tool("img", ToolOutputImage(image_url=f"data:image/png;base64,{_PNG}")),
        _tool(
            "mcp_list",
            [
                {"type": "text", "text": "hello"},
                {"type": "image", "image_url": f"data:image/jpeg;base64,{_PNG}"},
            ],
        ),
        _tool("mcp_single", {"type": "text", "text": "one"}),
        _tool("plain_dict", {"a": 1}),
        _tool("number", 42),
        _tool("remote_img", ToolOutputImage(image_url="https://example.com/x.png")),
    ]
    bridge = _bridge(tools)
    assert (await _call(bridge, "img"))["content"] == [
        {"type": "image", "data": _PNG, "mimeType": "image/png"}
    ]
    assert (await _call(bridge, "mcp_list"))["content"] == [
        {"type": "text", "text": "hello"},
        {"type": "image", "data": _PNG, "mimeType": "image/jpeg"},
    ]
    assert (await _call(bridge, "mcp_single"))["content"] == [{"type": "text", "text": "one"}]
    assert (await _call(bridge, "plain_dict"))["content"] == [{"type": "text", "text": "{'a': 1}"}]
    assert (await _call(bridge, "number"))["content"] == [{"type": "text", "text": "42"}]
    assert (await _call(bridge, "remote_img"))["content"] == [
        {"type": "text", "text": "[image: https://example.com/x.png]"}
    ]


@pytest.mark.asyncio
async def test_image_budget_note() -> None:
    tool = _tool("img", ToolOutputImage(image_url=f"data:image/png;base64,{_PNG}"))
    bridge = _bridge([tool], {"max_context_images": 1})
    assert len((await _call(bridge, "img", call_id="a"))["content"]) == 1
    second = (await _call(bridge, "img", call_id="b"))["content"]
    assert second[-1]["type"] == "text" and "snapshot -i" in second[-1]["text"]


@pytest.mark.asyncio
async def test_oversized_output_is_spilled_by_the_existing_wrapper() -> None:
    big = "\n".join(f"line {i}" for i in range(50_000))
    writes: dict[str, str] = {}

    async def writer(key: str, text: str) -> str:
        writes[key] = text
        return f"{output_store.WORKSPACE_SPILL_DIR}/{key}.txt"

    output_store.configure_spill_writer(writer)
    try:
        agent = factory.build_strix_agent(
            is_root=True,
            strict_tool_schemas=False,
            chat_completions_tools=True,
            extra_tools=[_tool("huge", big)],
        )
        bridge = _bridge(factory.materialize_agent_tools(agent, _session()))
        text = (await _call(bridge, "huge"))["content"][0]["text"]
    finally:
        output_store.configure_spill_writer(None)
    assert len(text) < len(big)
    [(key, stored)] = writes.items()
    assert stored == big
    assert f"{output_store.WORKSPACE_SPILL_DIR}/{key}.txt" in text


@pytest.mark.asyncio
async def test_approvals_block_text_passes_through_and_command_never_runs() -> None:
    settings = ActionApprovalSettings.model_validate({"enabled": True, "mode": "auto"})
    agent = factory.build_strix_agent(
        is_root=True, strict_tool_schemas=False, chat_completions_tools=True
    )
    session = _session()
    tools = factory.materialize_agent_tools(agent, session)
    coordinator = AgentCoordinator()
    await coordinator.register("a1", "root", None, task="authorized test")
    with patch.object(LlmJudge, "evaluate", return_value=(True, "deletes_data", None)):
        coordinator.action_approvals = ActionApprovalGuard(settings)
        context = {"coordinator": coordinator, "agent_id": "a1", "scan_targets": ["x.test"]}
        result = await _call(_bridge(tools, context), "exec_command", {"cmd": "rm -rf /data"})
    assert result["isError"] is False
    assert "Blocked by action approvals" in result["content"][0]["text"]
    session.exec.assert_not_called()


# -- per-turn cap, aborting, notices, lifecycle -----------------------------------------------


@pytest.mark.asyncio
async def test_per_response_call_cap() -> None:
    bridge = _bridge([_tool("t", "ok")], max_tool_calls_per_turn=2)
    for call_id in ("c1", "c2", "c3"):
        bridge.cycle.register_tool_use("msg_1", call_id)
    assert (await _call(bridge, "t", call_id="c1"))["content"][0]["text"] == "ok"
    assert (await _call(bridge, "t", call_id="c2"))["content"][0]["text"] == "ok"
    assert "[skipped]" in (await _call(bridge, "t", call_id="c3"))["content"][0]["text"]
    bridge.cycle.register_tool_use("msg_2", "c4")
    assert (await _call(bridge, "t", call_id="c4"))["content"][0]["text"] == "ok"


@pytest.mark.asyncio
async def test_aborting_cycle_does_not_execute() -> None:
    calls: list[str] = []

    async def invoke(_ctx: Any, raw: str) -> str:
        calls.append(raw)
        return "ran"

    tool = FunctionTool(name="t", description="", params_json_schema={}, on_invoke_tool=invoke)
    bridge = _bridge([tool])
    bridge.cycle.aborting = "budget"
    result = await _call(bridge, "t")
    assert result["content"][0]["text"].startswith("[stopped]")
    assert calls == []


@pytest.mark.asyncio
async def test_notices_go_on_the_last_result_of_a_batch() -> None:
    notices = Mock()
    notices.drain.return_value = ["[NOTICE] Turn budget: 7/10 used (70%)."]
    bridge = _bridge([_tool("t", "ok")], notices=notices)
    bridge.cycle.register_tool_use("m", "c1")
    bridge.cycle.register_tool_use("m", "c2")
    first = await _call(bridge, "t", call_id="c1")
    assert first["content"] == [{"type": "text", "text": "ok"}]
    notices.drain.assert_not_called()
    last = await _call(bridge, "t", call_id="c2")
    assert last["content"][-1]["text"].startswith("[NOTICE] Turn budget")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "output", "interactive", "stops"),
    [
        ("finish_scan", {"success": True, "scan_completed": True}, False, True),
        ("finish_scan", {"success": False, "error": "x"}, False, False),
        ("agent_finish", {"success": True, "agent_completed": True}, False, True),
        ("wait_for_user", {"success": True, "wait_outcome": "waiting"}, True, True),
        ("wait_for_agents", {"success": True, "wait_outcome": "waiting"}, False, False),
        ("think", {"success": True, "scan_completed": True}, False, False),
    ],
)
async def test_lifecycle_detection_and_post_tool_use_reply(
    name: str, output: dict[str, Any], interactive: bool, stops: bool
) -> None:
    records: list[ToolCallRecord] = []

    async def on_result(record: ToolCallRecord) -> None:
        records.append(record)

    bridge = _bridge(
        [_tool(name, json.dumps(output))], {"interactive": interactive}, on_tool_result=on_result
    )
    assert bridge.cycle.post_tool_use_reply() == {}
    await _call(bridge, name)
    assert bridge.cycle.stop_after_tools is stops
    assert records[0].lifecycle_stop is stops and records[0].call_id == "t1"
    expected = {"continue": False, "stopReason": "strix lifecycle"} if stops else {}
    assert bridge.cycle.post_tool_use_reply() == expected
    bridge.cycle.begin_cycle()
    assert bridge.cycle.post_tool_use_reply() == {}


def test_post_tool_use_waits_for_in_flight_calls() -> None:
    cycle = CycleState(stop_after_tools=True)
    cycle.begin_call("other")
    assert cycle.post_tool_use_reply() == {}
    cycle.end_call("other")
    assert cycle.post_tool_use_reply()["continue"] is False


# -- inline delivery of mid-turn messages -----------------------------------------------------


class _RecordingSession:
    """Stands in for the mirror session: reports what it receives to the bridge."""

    def __init__(self) -> None:
        self.items: list[Any] = []

    async def add_items(self, items: list[Any]) -> None:
        self.items.extend(items)
        note_session_items(items)


async def _graph(interactive: bool) -> tuple[AgentCoordinator, dict[str, Any], _RecordingSession]:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", None)
    await coordinator.register("child", "Recon", "root")
    session = _RecordingSession()
    await coordinator.attach_runtime("root", session=session)  # type: ignore[arg-type]
    context = {"coordinator": coordinator, "agent_id": "root", "interactive": interactive}
    return coordinator, context, session


@pytest.mark.asyncio
async def test_wait_for_user_delivers_the_waiting_message_inline() -> None:
    coordinator, context, session = await _graph(interactive=True)
    await coordinator.send("root", {"from": "user", "content": "also check /admin"})
    bridge = _bridge([wait_for_user], context)
    result = await _call(bridge, "wait_for_user")
    first = json.loads(result["content"][0]["text"])
    assert first["wait_outcome"] == "message_arrived"
    assert result["content"][1:] == [{"type": "text", "text": "also check /admin"}]
    assert session.items == [{"role": "user", "content": "also check /admin"}]
    assert bridge.cycle.stop_after_tools is False


@pytest.mark.asyncio
async def test_wait_for_agents_messages_are_not_duplicated() -> None:
    coordinator, context, session = await _graph(interactive=False)
    await coordinator.send("root", {"from": "child", "content": "found an XSS"})
    records: list[ToolCallRecord] = []

    async def on_result(record: ToolCallRecord) -> None:
        records.append(record)

    bridge = _bridge([wait_for_agents], context, on_tool_result=on_result)
    result = await _call(bridge, "wait_for_agents", {"timeout_seconds": 1})
    assert len(result["content"]) == 1
    payload = json.loads(result["content"][0]["text"])
    assert payload["wait_outcome"] == "message_arrived"
    assert "found an XSS" in payload["messages"][0]["content"]
    assert len(session.items) == 1
    assert records[0].inline_items == []


@pytest.mark.asyncio
async def test_session_items_outside_a_call_are_ignored() -> None:
    note_session_items([{"role": "user", "content": "stray"}])
    assert tool_bridge._session_items_sink.get() is None


def _status(coordinator: AgentCoordinator, agent_id: str) -> str:
    return coordinator.statuses[agent_id]


# -- pause gate ---------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pause_gate_holds_the_reply_until_resume() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("a1", "root", None)
    coordinator.set_budget_policy("pause")
    await coordinator.pause_budget()
    bridge = _bridge([_tool("t", "ok")], {"coordinator": coordinator, "agent_id": "a1"})

    reply = asyncio.create_task(_call(bridge, "t"))
    for _ in range(50):
        await asyncio.sleep(0)
    assert not reply.done()
    assert _status(coordinator, "a1") == "budget_paused"

    await coordinator.resume_budget()
    result = await asyncio.wait_for(reply, timeout=2)
    assert result["content"][0]["text"] == "ok"
    assert coordinator.statuses["a1"] == "running"


@pytest.mark.asyncio
async def test_pause_gate_parks_at_the_budget_limit_under_pause_policy() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("a1", "root", None)
    coordinator.set_budget_policy("pause")
    report_state = Mock()
    report_state.get_total_llm_cost.return_value = 5.0
    limit = {"usd": 5.0}
    bridge = _bridge(
        [_tool("t", "ok")],
        {"coordinator": coordinator, "agent_id": "a1"},
        max_budget_usd=lambda: limit["usd"],
    )
    with patch.object(tool_bridge, "get_global_report_state", return_value=report_state):
        reply = asyncio.create_task(_call(bridge, "t"))
        for _ in range(50):
            await asyncio.sleep(0)
        assert not reply.done()
        limit["usd"] = 10.0
        await coordinator.resume_budget()
        assert (await asyncio.wait_for(reply, timeout=2))["content"][0]["text"] == "ok"


@pytest.mark.asyncio
async def test_pause_gate_ignores_cost_under_stop_policy_and_after_lifecycle() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("a1", "root", None)
    report_state = Mock()
    report_state.get_total_llm_cost.return_value = 99.0
    context = {"coordinator": coordinator, "agent_id": "a1"}
    bridge = _bridge([_tool("t", "ok")], context, max_budget_usd=lambda: 1.0)
    with patch.object(tool_bridge, "get_global_report_state", return_value=report_state):
        assert (await _call(bridge, "t"))["content"][0]["text"] == "ok"

    await coordinator.pause_budget()
    finish = _tool("finish_scan", json.dumps({"success": True, "scan_completed": True}))
    result = await asyncio.wait_for(_call(_bridge([finish], context), "finish_scan"), timeout=2)
    assert json.loads(result["content"][0]["text"])["scan_completed"] is True
    assert coordinator.statuses["a1"] == "running"
