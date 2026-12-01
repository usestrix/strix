"""Strix tools served to Claude Code as an SDK-hosted MCP server.

Claude Code sends every MCP JSON-RPC message for the ``strix`` server over the
stream-json control channel (``control_request`` / ``mcp_message``). The process
client hands each one to :meth:`StrixMcpBridge.handle`, which answers it from the
agent's existing ``FunctionTool`` objects: schemas are passed through unchanged
and calls run through ``agents.tool.invoke_function_tool`` with a real
``ToolContext``, so every Strix wrapper (argument coercion, approvals, output
bounding and spill, registration reminders, SDK timeouts) runs as on the SDK path.

``handle`` can block for as long as the tool does (``wait_for_agents``, approval
waits, the pause gate), so the caller must run it in its own task per request.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import re
import time
import uuid
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import metadata
from typing import TYPE_CHECKING, Any, Protocol

from agents import RunContextWrapper
from agents.items import ItemHelpers
from agents.tool import FunctionTool, default_tool_error_function, invoke_function_tool
from agents.tool_context import ToolContext

from strix.agents.factory import lifecycle_tool_completed, wait_tool_parked
from strix.config import load_settings
from strix.core.agents import coordinator_from_context
from strix.credentials.redactor import redact_text, redact_tool_output
from strix.report.state import get_global_report_state, record_tool_call


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

    from agents.agent import AgentBase

    from strix.core.agents import AgentCoordinator


logger = logging.getLogger(__name__)

__all__ = [
    "SERVER_NAME",
    "TOOL_USE_ID_META_KEY",
    "CycleState",
    "NoticeSource",
    "StrixMcpBridge",
    "ToolCallRecord",
    "TurnInputSource",
    "note_session_items",
    "tool_output_to_mcp_content",
]

SERVER_NAME = "strix"
TOOL_USE_ID_META_KEY = "claudecode/toolUseId"
_ALWAYS_LOAD_META_KEY = "anthropic/alwaysLoad"
_MAX_RESULT_SIZE_META_KEY = "anthropic/maxResultSizeChars"
_LATEST_PROTOCOL_VERSION = "2025-11-25"
_SUPPORTED_PROTOCOL_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"})
# Results are bounded by Strix's own wrappers before they get here, so the CLI's
# cap only has to stay out of the way: room for a bounded result plus messages
# delivered inline and the occasional screenshot.
_MIN_RESULT_SIZE_CHARS = 1_000_000

_JSONRPC_INVALID_REQUEST = -32600
_JSONRPC_METHOD_NOT_FOUND = -32601
_JSONRPC_INVALID_PARAMS = -32602

_DATA_URL_RE = re.compile(r"^data:(?P<mime>[^;,]+)(?:;[^,;]+)*;base64,(?P<data>.*)$", re.DOTALL)

_STOPPED_TEXT = "[stopped] The run is stopping; this tool call was not executed."
_IMAGE_BUDGET_NOTE = (
    "[note] This conversation now holds {count} images, and older ones are not dropped "
    "until the context is compacted. Prefer text snapshots (`snapshot -i`) over "
    "screenshots unless you need to see the page."
)

_session_items_sink: ContextVar[list[Any] | None] = ContextVar(
    "strix_claude_code_session_items", default=None
)


def note_session_items(items: Sequence[Any]) -> None:
    """Record items written to the agent's session during a bridged tool call.

    The mirror session calls this from ``add_items``. Items written while a tool
    runs (``wait_for_user`` or ``consume_pending`` draining the mailbox) reach an
    SDK-path model through session replay; the bridge appends them to the tool
    result instead. Outside a bridged call this does nothing.
    """
    sink = _session_items_sink.get()
    if sink is not None:
        sink.extend(items)


class TurnInputSource(Protocol):
    """The agent's conversation so far, as ``ToolContext.turn_input`` (the mirror session)."""

    async def turn_input(self) -> list[Any]: ...


class NoticeSource(Protocol):
    """Pending turn/budget notices to append to the last tool result before a model call."""

    def drain(self) -> list[str]: ...


@dataclass
class ToolCallRecord:
    """One finished ``tools/call``, handed to ``on_tool_result``."""

    call_id: str
    name: str
    arguments: str
    output: Any
    content: list[dict[str, Any]]
    is_error: bool
    executed: bool
    started_at: datetime
    duration_ms: int
    inline_items: list[Any] = field(default_factory=list)
    lifecycle_stop: bool = False


@dataclass
class CycleState:
    """Per-cycle state shared by the engine and the bridge.

    The engine registers every ``tool_use`` block it reads from an assistant
    message (``register_tool_use``) before Claude Code calls the tool, which lets
    the bridge apply the per-response call cap and know when a batch is done.
    """

    aborting: str | None = None
    stop_after_tools: bool = False
    current_message_id: str | None = None
    _message_of: dict[str, str] = field(default_factory=dict)
    _calls_of: dict[str, list[str]] = field(default_factory=dict)
    _answered: set[str] = field(default_factory=set)
    _in_flight: set[str] = field(default_factory=set)

    def begin_cycle(self) -> None:
        """Reset for a new cycle (one user message → ``result``)."""
        self.aborting = None
        self.stop_after_tools = False
        self.current_message_id = None
        self._message_of.clear()
        self._calls_of.clear()
        self._answered.clear()
        self._in_flight.clear()

    def register_tool_use(self, message_id: str, call_id: str) -> None:
        """Record that assistant message ``message_id`` asked for tool call ``call_id``."""
        self.current_message_id = message_id
        if call_id in self._message_of:
            return
        self._message_of[call_id] = message_id
        self._calls_of.setdefault(message_id, []).append(call_id)

    def call_index(self, call_id: str) -> int:
        """1-based position of ``call_id`` among its message's tool calls."""
        if call_id not in self._message_of:
            self.register_tool_use(self.current_message_id or "", call_id)
        return self._calls_of[self._message_of[call_id]].index(call_id) + 1

    def batch_outstanding(self, call_id: str) -> bool:
        """Whether another call of ``call_id``'s message has not been answered yet."""
        message_id = self._message_of.get(call_id)
        if message_id is None:
            return bool(self._in_flight - {call_id})
        return any(
            other != call_id and other not in self._answered
            for other in self._calls_of.get(message_id, ())
        )

    @property
    def calls_in_flight(self) -> int:
        return len(self._in_flight)

    def begin_call(self, call_id: str) -> None:
        self._in_flight.add(call_id)

    def end_call(self, call_id: str) -> None:
        self._in_flight.discard(call_id)
        self._answered.add(call_id)

    def post_tool_use_reply(self) -> dict[str, Any]:
        """The ``PostToolUse`` hook answer: end the turn after a lifecycle tool."""
        if self.stop_after_tools and not self._in_flight:
            return {"continue": False, "stopReason": "strix lifecycle"}
        return {}


def _text(text: str) -> dict[str, Any]:
    return {"type": "text", "text": text}


def _image_block(url: str) -> dict[str, Any] | None:
    match = _DATA_URL_RE.match(url)
    if match is None:
        return None
    return {"type": "image", "data": match["data"], "mimeType": match["mime"]}


def tool_output_to_mcp_content(output: Any) -> list[dict[str, Any]]:
    """Convert a tool's return value to MCP content blocks.

    Uses the SDK's own conversion, so a value is structured (text/image blocks)
    or ``str()``-ed exactly when the SDK path would do the same.
    """
    converted = ItemHelpers._convert_tool_output(output)
    if isinstance(converted, str):
        return [_text(converted)]
    blocks: list[dict[str, Any]] = []
    for item in converted:
        part: dict[str, Any] = dict(item)
        kind = part.get("type")
        if kind == "input_text":
            blocks.append(_text(str(part.get("text", ""))))
        elif kind == "input_image":
            url = part.get("image_url")
            image = _image_block(url) if isinstance(url, str) else None
            if image is not None:
                blocks.append(image)
            else:
                ref = url if isinstance(url, str) else part.get("file_id")
                blocks.append(_text(f"[image: {ref}]"))
        else:
            ref = part.get("filename") or part.get("file_url") or part.get("file_id")
            blocks.append(_text(f"[file: {ref}]" if ref else "[file]"))
    return blocks or [_text("")]


def _item_text(item: Any) -> str | None:
    """The user-visible text of a session item that should reach the model, if any."""
    if not isinstance(item, dict) or item.get("role") != "user":
        return None
    content = item.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [
            str(part.get("text", ""))
            for part in content
            if isinstance(part, dict) and part.get("type") in {"input_text", "text"}
        ]
        return "\n".join(parts) if parts else None
    return None


def _returned_message_texts(output: Any) -> set[str]:
    """Message texts a tool already put in its own result (``wait_for_agents``)."""
    if not isinstance(output, str):
        return set()
    try:
        parsed = json.loads(output)
    except (TypeError, ValueError):
        return set()
    messages = parsed.get("messages") if isinstance(parsed, dict) else None
    if not isinstance(messages, list):
        return set()
    return {
        message["content"]
        for message in messages
        if isinstance(message, dict) and isinstance(message.get("content"), str)
    }


def _server_version() -> str:
    try:
        return metadata.version("strix-agent")
    except metadata.PackageNotFoundError:
        return "0"


def _rpc_result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _rpc_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


class StrixMcpBridge:
    """Answer Claude Code's MCP JSON-RPC for one Strix agent."""

    def __init__(
        self,
        *,
        agent: AgentBase[Any] | None,
        context: dict[str, Any],
        tools: Sequence[FunctionTool],
        cycle: CycleState | None = None,
        mirror: TurnInputSource | None = None,
        notices: NoticeSource | None = None,
        on_tool_result: Callable[[ToolCallRecord], Awaitable[None]] | None = None,
        max_budget_usd: Callable[[], float | None] | None = None,
        max_tool_calls_per_turn: int | None = None,
        record_tool_timings: bool | None = None,
        max_result_size_chars: int | None = None,
        server_name: str = SERVER_NAME,
    ) -> None:
        settings = load_settings()
        self._agent = agent
        self._context = context
        self._tools = list(tools)
        self.cycle = cycle if cycle is not None else CycleState()
        self._mirror = mirror
        self._notices = notices
        self._on_tool_result = on_tool_result
        self._max_budget_usd = max_budget_usd
        self._max_calls = (
            settings.llm.max_tool_calls_per_turn
            if max_tool_calls_per_turn is None
            else max_tool_calls_per_turn
        )
        self._record_timings = (
            settings.telemetry.run_record_timings
            if record_tool_timings is None
            else record_tool_timings
        )
        self._max_result_size_chars = (
            max(_MIN_RESULT_SIZE_CHARS, 4 * settings.context.tool_output_max_bytes)
            if max_result_size_chars is None
            else max_result_size_chars
        )
        self._server_name = server_name
        self._images_seen = 0

    # -- JSON-RPC -----------------------------------------------------------------

    async def handle(  # noqa: PLR0911 - one return per JSON-RPC method.
        self, server_name: str, message: dict[str, Any]
    ) -> dict[str, Any]:
        """Answer one JSON-RPC message; notifications get an empty result."""
        request_id = message.get("id") if isinstance(message, dict) else None
        if not isinstance(message, dict) or not isinstance(message.get("method"), str):
            return _rpc_error(request_id, _JSONRPC_INVALID_REQUEST, "Invalid Request")
        if server_name != self._server_name:
            return _rpc_error(
                request_id, _JSONRPC_INVALID_PARAMS, f"Unknown MCP server {server_name!r}"
            )
        method: str = message["method"]
        params = message.get("params")
        if not isinstance(params, dict):
            params = {}

        if method.startswith("notifications/"):
            return {"jsonrpc": "2.0", "result": {}}
        if method == "initialize":
            return _rpc_result(request_id, self._initialize_result(params))
        if method == "ping":
            return _rpc_result(request_id, {})
        if method == "tools/list":
            return _rpc_result(request_id, {"tools": await self.list_tools()})
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str):
                return _rpc_error(request_id, _JSONRPC_INVALID_PARAMS, "tools/call needs a name")
            arguments = params.get("arguments")
            meta = params.get("_meta")
            call_id = meta.get(TOOL_USE_ID_META_KEY) if isinstance(meta, dict) else None
            result = await self.call_tool(
                name,
                arguments if isinstance(arguments, dict) else {},
                call_id=call_id if isinstance(call_id, str) and call_id else None,
            )
            return _rpc_result(request_id, result)
        return _rpc_error(request_id, _JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}")

    def _initialize_result(self, params: dict[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        version = (
            requested
            if isinstance(requested, str) and requested in _SUPPORTED_PROTOCOL_VERSIONS
            else _LATEST_PROTOCOL_VERSION
        )
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": self._server_name, "version": _server_version()},
        }

    # -- tools/list ---------------------------------------------------------------

    async def _is_enabled(self, tool: FunctionTool) -> bool:
        attr = tool.is_enabled
        if isinstance(attr, bool):
            return attr
        result = attr(RunContextWrapper(context=self._context), self._agent)  # type: ignore[arg-type]
        if inspect.isawaitable(result):
            result = await result
        return bool(result)

    async def enabled_tools(self) -> list[FunctionTool]:
        """The agent's enabled tools, in ``agent.tools`` + capability order."""
        flags = await asyncio.gather(*(self._is_enabled(tool) for tool in self._tools))
        return [tool for tool, enabled in zip(self._tools, flags, strict=True) if enabled]

    async def list_tools(self) -> list[dict[str, Any]]:
        """MCP tool definitions: Strix's names, descriptions and schemas, unchanged."""
        return [
            {
                "name": tool.name,
                "description": tool.description,
                "inputSchema": tool.params_json_schema,
                "_meta": {
                    _ALWAYS_LOAD_META_KEY: True,
                    _MAX_RESULT_SIZE_META_KEY: self._max_result_size_chars,
                },
            }
            for tool in await self.enabled_tools()
        ]

    # -- tools/call ---------------------------------------------------------------

    async def call_tool(
        self, name: str, arguments: dict[str, Any], *, call_id: str | None = None
    ) -> dict[str, Any]:
        """Run one tool call and return an MCP ``CallToolResult``."""
        call_id = call_id or f"call_{uuid.uuid4().hex}"
        raw = json.dumps(arguments, ensure_ascii=False)
        started_at = datetime.now(UTC)
        started = time.monotonic()
        tool = next((t for t in await self.enabled_tools() if t.name == name), None)
        cycle = self.cycle
        cycle.begin_call(call_id)
        try:
            if tool is None:
                # Parity with tool_not_found_behavior="return_error_to_model".
                return await self._finish(
                    call_id,
                    name,
                    raw,
                    f"Tool '{name}' not found.",
                    started_at,
                    started,
                    is_error=True,
                    executed=False,
                )
            if self._max_calls > 0 and cycle.call_index(call_id) > self._max_calls:
                text = (
                    f"[skipped] This response already issued {self._max_calls} tool calls, "
                    "the per-response limit, so this call was not executed. Issue fewer "
                    "calls per response."
                )
                return await self._finish(
                    call_id, name, raw, text, started_at, started, executed=False
                )
            if cycle.aborting:
                return await self._finish(
                    call_id, name, raw, _STOPPED_TEXT, started_at, started, executed=False
                )

            sink: list[Any] = []
            token = _session_items_sink.set(sink)
            try:
                output = await self._invoke(tool, call_id, raw)
            finally:
                _session_items_sink.reset(token)
            return await self._finish(
                call_id, name, raw, output, started_at, started, session_items=sink
            )
        finally:
            cycle.end_call(call_id)

    async def _invoke(self, tool: FunctionTool, call_id: str, raw: str) -> Any:
        turn_input = await self._mirror.turn_input() if self._mirror is not None else None
        tool_ctx: ToolContext[Any] = ToolContext(
            context=self._context,
            tool_name=tool.name,
            tool_call_id=call_id,
            tool_arguments=raw,
            agent=self._agent,
            turn_input=turn_input,
        )
        try:
            return await invoke_function_tool(function_tool=tool, context=tool_ctx, arguments=raw)
        except Exception as exc:  # noqa: BLE001 - tool errors are model-visible results.
            logger.debug(
                "Tool %s raised; returning the error as its result", tool.name, exc_info=True
            )
            return redact_text(str(default_tool_error_function(tool_ctx, exc)))

    async def _finish(
        self,
        call_id: str,
        name: str,
        raw: str,
        output: Any,
        started_at: datetime,
        started: float,
        *,
        is_error: bool = False,
        executed: bool = True,
        session_items: list[Any] | None = None,
    ) -> dict[str, Any]:
        output = redact_tool_output(output)
        content = tool_output_to_mcp_content(output)

        inline_items: list[Any] = []
        if session_items:
            already_returned = _returned_message_texts(output)
            for item in session_items:
                text = _item_text(item)
                if text is None or text in already_returned:
                    continue
                inline_items.append(item)
                content.append(_text(redact_text(text)))

        images = sum(1 for block in content if block.get("type") == "image")
        if images:
            self._images_seen += images
            max_images = self._context.get("max_context_images")
            if isinstance(max_images, int) and self._images_seen > max_images:
                content.append(_text(_IMAGE_BUDGET_NOTE.format(count=self._images_seen)))

        lifecycle_stop = executed and (
            lifecycle_tool_completed(name, output)
            or (bool(self._context.get("interactive")) and wait_tool_parked(name, output))
        )
        if lifecycle_stop:
            self.cycle.stop_after_tools = True

        if (
            self._notices is not None
            and not self.cycle.stop_after_tools
            and not self.cycle.batch_outstanding(call_id)
        ):
            content.extend(_text(notice) for notice in self._notices.drain())

        duration_ms = round((time.monotonic() - started) * 1000)
        if executed and self._record_timings:
            agent_id = self._context.get("agent_id")
            record_tool_call(
                started_at=started_at,
                agent_id=agent_id if isinstance(agent_id, str) else None,
                tool=name,
                duration_ms=duration_ms,
            )

        if self._on_tool_result is not None:
            record = ToolCallRecord(
                call_id=call_id,
                name=name,
                arguments=raw,
                output=output,
                content=content,
                is_error=is_error,
                executed=executed,
                started_at=started_at,
                duration_ms=duration_ms,
                inline_items=inline_items,
                lifecycle_stop=lifecycle_stop,
            )
            try:
                await self._on_tool_result(record)
            except Exception:
                logger.exception("on_tool_result failed for %s (%s)", name, call_id)

        if not self.cycle.stop_after_tools:
            await self._pause_gate()
        return {"content": content, "isError": is_error}

    # -- pause gate ---------------------------------------------------------------

    def _should_pause(self, coordinator: AgentCoordinator) -> bool:
        """The ``ReportUsageHooks._pause_if_*`` predicates, as of now."""
        if coordinator.operator_paused:
            return True
        if coordinator.budget_policy != "pause":
            return False
        if coordinator.budget_paused:
            return True
        limit = self._max_budget_usd() if self._max_budget_usd is not None else None
        if limit is None:
            return False
        report_state = get_global_report_state()
        return report_state is not None and report_state.get_total_llm_cost() >= limit

    async def _pause_gate(self) -> None:
        """Hold the reply (so Claude Code's next model call) while the scan is paused."""
        coordinator = coordinator_from_context(self._context)
        agent_id = self._context.get("agent_id")
        if coordinator is None or not isinstance(agent_id, str):
            return
        while not coordinator.budget_stopped and not self.cycle.aborting:
            epoch = coordinator.resume_epoch
            if not self._should_pause(coordinator):
                return
            if not await coordinator.park_for_budget(agent_id):
                return
            await coordinator.wait_for_budget_resume(agent_id, parked_epoch=epoch)
