"""Typed view of the Claude Code stream-json protocol (design Appendix B).

Every inbound line is parsed into one frozen dataclass. Each keeps the decoded JSON in
``raw`` so callers can reach fields this module does not model; unknown ``type`` values
become :class:`UnknownMessage` rather than errors, so a CLI that adds message kinds
does not break a scan. Builders for the outbound lines live at the bottom.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, cast

from strix.llm.claude_code.errors import ClaudeCodeProtocolError


if TYPE_CHECKING:
    from collections.abc import Callable


JsonObject = dict[str, Any]


def as_object(value: Any) -> JsonObject | None:
    """``value`` as a JSON object, or ``None`` when it is anything else."""
    return cast("JsonObject", value) if isinstance(value, dict) else None


def _obj(value: Any) -> JsonObject:
    return as_object(value) or {}


def _list(value: Any) -> list[Any]:
    if not isinstance(value, list):
        return []
    return cast("list[object]", value)


def _objects(value: Any) -> list[JsonObject]:
    return [obj for item in _list(value) if (obj := as_object(item)) is not None]


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    return value if isinstance(value, int) else None


def _float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    return float(value) if isinstance(value, int | float) else None


# ---------------------------------------------------------------------------
# CLI -> Strix
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SystemInit:
    """``{"type":"system","subtype":"init"}``: emitted at the start of every turn."""

    session_id: str
    model: str
    tools: list[str]
    mcp_servers: list[JsonObject]
    cli_version: str | None
    permission_mode: str | None
    raw: JsonObject = field(repr=False)


@dataclass(frozen=True, slots=True)
class SystemMessage:
    """Any other ``system`` message (``compact_boundary``, ``status``, ...)."""

    subtype: str | None
    session_id: str | None
    raw: JsonObject = field(repr=False)


@dataclass(frozen=True, slots=True)
class AssistantMessage:
    """One assistant content block (the CLI emits one line per block).

    ``usage`` repeats across all lines of one API message: de-duplicate by
    ``message_id`` (P2).
    """

    message_id: str | None
    model: str | None
    content: list[JsonObject]
    usage: JsonObject | None
    stop_reason: str | None
    parent_tool_use_id: str | None
    session_id: str | None
    raw: JsonObject = field(repr=False)

    @property
    def tool_uses(self) -> list[JsonObject]:
        return [b for b in self.content if b.get("type") == "tool_use"]

    @property
    def text(self) -> str:
        parts = [b.get("text") for b in self.content if b.get("type") == "text"]
        return "".join(p for p in parts if isinstance(p, str))


@dataclass(frozen=True, slots=True)
class UserMessage:
    """A ``user`` line from the CLI: tool results, or a replayed/synthetic user turn."""

    content: list[JsonObject] | str
    parent_tool_use_id: str | None
    session_id: str | None
    raw: JsonObject = field(repr=False)

    @property
    def tool_results(self) -> list[JsonObject]:
        if isinstance(self.content, str):
            return []
        return [b for b in self.content if b.get("type") == "tool_result"]


@dataclass(frozen=True, slots=True)
class StreamEvent:
    """``stream_event`` (with ``--include-partial-messages``): a raw Anthropic SSE event."""

    event: JsonObject
    parent_tool_use_id: str | None
    session_id: str | None
    raw: JsonObject = field(repr=False)

    @property
    def event_type(self) -> str | None:
        return _str(self.event.get("type"))

    @property
    def text_delta(self) -> str | None:
        """The text of a ``content_block_delta``/``text_delta`` event, else ``None``."""
        if self.event_type != "content_block_delta":
            return None
        delta = _obj(self.event.get("delta"))
        if delta.get("type") != "text_delta":
            return None
        return _str(delta.get("text"))


@dataclass(frozen=True, slots=True)
class ResultMessage:
    """``result``: the end of one turn. ``total_cost_usd`` is cumulative per session (P2)."""

    subtype: str
    is_error: bool
    stop_reason: str | None
    result: str | None
    session_id: str | None
    total_cost_usd: float | None
    usage: JsonObject
    model_usage: JsonObject
    num_turns: int | None
    duration_ms: int | None
    api_error_status: int | None
    terminal_reason: str | None
    errors: list[Any]
    raw: JsonObject = field(repr=False)
    safety_stops: int = 0

    @property
    def ok(self) -> bool:
        return self.subtype == "success" and not self.is_error


@dataclass(frozen=True, slots=True)
class RateLimitInfo:
    status: str | None
    rate_limit_type: str | None
    utilization: float | None
    resets_at: int | None
    raw: JsonObject = field(repr=False)

    @property
    def rejected(self) -> bool:
        return self.status == "rejected"

    @property
    def warning(self) -> bool:
        return self.status == "allowed_warning" or (
            self.utilization is not None and self.utilization >= 0.9
        )


@dataclass(frozen=True, slots=True)
class RateLimitEvent:
    info: RateLimitInfo
    session_id: str | None
    raw: JsonObject = field(repr=False)


@dataclass(frozen=True, slots=True)
class ControlRequest:
    """A ``control_request`` the CLI sends to Strix (``mcp_message``, ``hook_callback``, ...)."""

    request_id: str
    subtype: str
    request: JsonObject
    raw: JsonObject = field(repr=False)


@dataclass(frozen=True, slots=True)
class ControlResponse:
    """The CLI's answer to a ``control_request`` Strix sent."""

    request_id: str
    subtype: str
    response: JsonObject
    error: str | None
    raw: JsonObject = field(repr=False)

    @property
    def ok(self) -> bool:
        return self.subtype == "success"


@dataclass(frozen=True, slots=True)
class ControlCancelRequest:
    """The CLI withdraws a ``control_request`` it sent earlier."""

    request_id: str
    raw: JsonObject = field(repr=False)


@dataclass(frozen=True, slots=True)
class UnknownMessage:
    type: str | None
    raw: JsonObject = field(repr=False)


Message = (
    SystemInit
    | SystemMessage
    | AssistantMessage
    | UserMessage
    | StreamEvent
    | ResultMessage
    | RateLimitEvent
    | ControlRequest
    | ControlResponse
    | ControlCancelRequest
    | UnknownMessage
)
"""Every message the CLI can send."""

StreamMessage = (
    SystemInit
    | SystemMessage
    | AssistantMessage
    | UserMessage
    | StreamEvent
    | ResultMessage
    | RateLimitEvent
    | UnknownMessage
)
"""The messages :class:`ClaudeCodeProcess` hands to its consumer (control traffic is
handled internally)."""


def _parse_system(data: JsonObject) -> SystemInit | SystemMessage:
    subtype = _str(data.get("subtype"))
    if subtype != "init":
        return SystemMessage(subtype=subtype, session_id=_str(data.get("session_id")), raw=data)
    session_id = _str(data.get("session_id"))
    model = _str(data.get("model"))
    if not session_id or not model:
        raise ClaudeCodeProtocolError(
            "system/init without session_id or model",
            cli_version=_str(data.get("claude_code_version")),
        )
    return SystemInit(
        session_id=session_id,
        model=model,
        tools=[t for t in _list(data.get("tools")) if isinstance(t, str)],
        mcp_servers=_objects(data.get("mcp_servers")),
        cli_version=_str(data.get("claude_code_version")),
        permission_mode=_str(data.get("permissionMode")),
        raw=data,
    )


def _parse_assistant(data: JsonObject) -> AssistantMessage:
    message = _obj(data.get("message"))
    usage = message.get("usage")
    return AssistantMessage(
        message_id=_str(message.get("id")),
        model=_str(message.get("model")),
        content=_objects(message.get("content")),
        usage=as_object(usage),
        stop_reason=_str(message.get("stop_reason")),
        parent_tool_use_id=_str(data.get("parent_tool_use_id")),
        session_id=_str(data.get("session_id")),
        raw=data,
    )


def _parse_user(data: JsonObject) -> UserMessage:
    message = _obj(data.get("message"))
    content = message.get("content")
    parsed: list[JsonObject] | str = content if isinstance(content, str) else _objects(content)
    return UserMessage(
        content=parsed,
        parent_tool_use_id=_str(data.get("parent_tool_use_id")),
        session_id=_str(data.get("session_id")),
        raw=data,
    )


def _parse_result(data: JsonObject) -> ResultMessage:
    return ResultMessage(
        subtype=_str(data.get("subtype")) or "",
        is_error=data.get("is_error") is True,
        stop_reason=_str(data.get("stop_reason")),
        result=_str(data.get("result")),
        session_id=_str(data.get("session_id")),
        total_cost_usd=_float(data.get("total_cost_usd")),
        usage=_obj(data.get("usage")),
        model_usage=_obj(data.get("modelUsage")),
        num_turns=_int(data.get("num_turns")),
        duration_ms=_int(data.get("duration_ms")),
        api_error_status=_int(data.get("api_error_status")),
        terminal_reason=_str(data.get("terminal_reason")),
        errors=_list(data.get("errors")),
        safety_stops=_int(data.get("safety_stops")) or 0,
        raw=data,
    )


def parse_rate_limit_info(info: Any) -> RateLimitInfo:
    data = _obj(info)
    return RateLimitInfo(
        status=_str(data.get("status")),
        rate_limit_type=_str(data.get("rateLimitType")),
        utilization=_float(data.get("utilization")),
        resets_at=_int(data.get("resetsAt")),
        raw=data,
    )


def _parse_control_request(data: JsonObject) -> ControlRequest:
    request_id = _str(data.get("request_id"))
    request = _obj(data.get("request"))
    subtype = _str(request.get("subtype"))
    if not request_id or not subtype:
        raise ClaudeCodeProtocolError("control_request without request_id or subtype")
    return ControlRequest(request_id=request_id, subtype=subtype, request=request, raw=data)


def _parse_control_response(data: JsonObject) -> ControlResponse:
    response = _obj(data.get("response"))
    request_id = _str(response.get("request_id"))
    if not request_id:
        raise ClaudeCodeProtocolError("control_response without request_id")
    error = response.get("error")
    return ControlResponse(
        request_id=request_id,
        subtype=_str(response.get("subtype")) or "",
        response=_obj(response.get("response")),
        error=error if isinstance(error, str) else (json.dumps(error) if error else None),
        raw=data,
    )


def _parse_stream_event(data: JsonObject) -> StreamEvent:
    return StreamEvent(
        event=_obj(data.get("event")),
        parent_tool_use_id=_str(data.get("parent_tool_use_id")),
        session_id=_str(data.get("session_id")),
        raw=data,
    )


def _parse_rate_limit_event(data: JsonObject) -> RateLimitEvent:
    return RateLimitEvent(
        info=parse_rate_limit_info(data.get("rate_limit_info")),
        session_id=_str(data.get("session_id")),
        raw=data,
    )


def _parse_control_cancel(data: JsonObject) -> ControlCancelRequest:
    request_id = _str(data.get("request_id"))
    if not request_id:
        raise ClaudeCodeProtocolError("control_cancel_request without request_id")
    return ControlCancelRequest(request_id=request_id, raw=data)


_PARSERS: dict[str, Callable[[JsonObject], Message]] = {
    "system": _parse_system,
    "assistant": _parse_assistant,
    "user": _parse_user,
    "stream_event": _parse_stream_event,
    "result": _parse_result,
    "rate_limit_event": _parse_rate_limit_event,
    "control_request": _parse_control_request,
    "control_response": _parse_control_response,
    "control_cancel_request": _parse_control_cancel,
}


def parse_message(data: Any) -> Message:
    """Turn one decoded stream-json object into a typed message."""
    obj = as_object(data)
    if obj is None:
        raise ClaudeCodeProtocolError(f"expected a JSON object, got {type(data).__name__}")
    kind = _str(obj.get("type"))
    parser = _PARSERS.get(kind or "")
    if parser is None:
        return UnknownMessage(type=kind, raw=obj)
    return parser(obj)


def parse_line(line: bytes | str) -> Message:
    """Decode and parse one stdout line. Raises :class:`ClaudeCodeProtocolError`."""
    try:
        data = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        text = line if isinstance(line, str) else line[:200].decode("utf-8", "replace")
        raise ClaudeCodeProtocolError(f"unparseable stream-json line: {text[:200]!r}") from exc
    return parse_message(data)


# ---------------------------------------------------------------------------
# Strix -> CLI
# ---------------------------------------------------------------------------


def user_message(content: str | list[JsonObject]) -> JsonObject:
    """A ``user`` turn. A plain string becomes one text block."""
    blocks = [{"type": "text", "text": content}] if isinstance(content, str) else content
    return {"type": "user", "message": {"role": "user", "content": blocks}}


def control_request(request_id: str, subtype: str, **fields: Any) -> JsonObject:
    return {
        "type": "control_request",
        "request_id": request_id,
        "request": {"subtype": subtype, **fields},
    }


def control_success(request_id: str, response: JsonObject) -> JsonObject:
    return {
        "type": "control_response",
        "response": {"subtype": "success", "request_id": request_id, "response": response},
    }


def control_error(request_id: str, error: str) -> JsonObject:
    return {
        "type": "control_response",
        "response": {"subtype": "error", "request_id": request_id, "error": error},
    }


def hook_matcher(
    matcher: str | None,
    callback_ids: list[str],
    *,
    timeout: float | None = None,
) -> JsonObject:
    """One entry of ``initialize.hooks[<event>]``: ``{"matcher", "hookCallbackIds"}``."""
    entry: JsonObject = {"matcher": matcher, "hookCallbackIds": list(callback_ids)}
    if timeout is not None:
        entry["timeout"] = timeout
    return entry


def encode(message: JsonObject) -> bytes:
    """Serialise one outbound message as a newline-terminated stream-json line."""
    return (json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


__all__ = [
    "AssistantMessage",
    "ControlCancelRequest",
    "ControlRequest",
    "ControlResponse",
    "JsonObject",
    "Message",
    "RateLimitEvent",
    "RateLimitInfo",
    "ResultMessage",
    "StreamEvent",
    "StreamMessage",
    "SystemInit",
    "SystemMessage",
    "UnknownMessage",
    "UserMessage",
    "as_object",
    "control_error",
    "control_request",
    "control_success",
    "encode",
    "hook_matcher",
    "parse_line",
    "parse_message",
    "parse_rate_limit_info",
    "user_message",
]
