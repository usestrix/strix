"""Claude Code output as openai-agents run items and stream events (design §6.1, §6.2).

The Go TUI bridge (``TuiLiveView.ingest_sdk_event``), ``execution._said_to_user`` and
``execution._structured_provider_refusal`` read real openai-agents item types, so the
engine emits those: :class:`EventAdapter` builds them from CLI messages and bridge
results. Each item's ``to_input_item()`` is also the shape written to the mirror
session, which ``TuiLiveView.hydrate_from_run_dir`` and the viewer replay.
"""

from __future__ import annotations

import json
import re
import uuid
from typing import TYPE_CHECKING, Any, cast

from agents.items import ItemHelpers, MessageOutputItem, ToolCallItem, ToolCallOutputItem
from agents.stream_events import RawResponsesStreamEvent, RunItemStreamEvent
from openai.types.responses import (
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputRefusal,
    ResponseOutputText,
    ResponseTextDeltaEvent,
)


if TYPE_CHECKING:
    from agents.items import TResponseInputItem

    from strix.llm.claude_code.tool_bridge import ToolCallRecord


__all__ = [
    "MCP_TOOL_PREFIX",
    "EventAdapter",
    "bare_tool_name",
    "user_content_blocks",
]

MCP_TOOL_PREFIX = "mcp__strix__"
_DATA_URL_RE = re.compile(r"^data:(?P<mime>[^;,]+)(?:;[^,;]+)*;base64,(?P<data>.*)$", re.DOTALL)


def bare_tool_name(name: str) -> str:
    """``mcp__strix__finish_scan`` → ``finish_scan`` (Strix records bare names, §6.1)."""
    return name.removeprefix(MCP_TOOL_PREFIX)


def _message_id() -> str:
    return f"msg_cc_{uuid.uuid4().hex[:24]}"


class EventAdapter:
    """Builds the items and events of one agent's cycles."""

    def __init__(self, agent: Any) -> None:
        self._agent = agent
        self._sequence = 0

    def text_delta(self, text: str) -> RawResponsesStreamEvent:
        self._sequence += 1
        data = ResponseTextDeltaEvent(
            type="response.output_text.delta",
            content_index=0,
            delta=text,
            item_id="",
            logprobs=[],
            output_index=0,
            sequence_number=self._sequence,
        )
        return RawResponsesStreamEvent(data=data)

    def message(self, text: str, message_id: str | None = None) -> MessageOutputItem:
        raw = ResponseOutputMessage(
            id=message_id or _message_id(),
            content=[ResponseOutputText(annotations=[], text=text, type="output_text")],
            role="assistant",
            status="completed",
            type="message",
        )
        return MessageOutputItem(agent=self._agent, raw_item=raw)

    def refusal(self, text: str, message_id: str | None = None) -> MessageOutputItem:
        """A refusal item, which ``_structured_provider_refusal`` turns into a failure."""
        raw = ResponseOutputMessage(
            id=message_id or _message_id(),
            content=[ResponseOutputRefusal(refusal=text, type="refusal")],
            role="assistant",
            status="completed",
            type="message",
        )
        return MessageOutputItem(agent=self._agent, raw_item=raw)

    def tool_call(self, call_id: str, name: str, arguments: Any) -> ToolCallItem:
        raw = ResponseFunctionToolCall(
            arguments=arguments if isinstance(arguments, str) else json.dumps(arguments),
            call_id=call_id,
            name=bare_tool_name(name),
            type="function_call",
            status="completed",
        )
        return ToolCallItem(agent=self._agent, raw_item=raw)

    def tool_output(self, record: ToolCallRecord) -> ToolCallOutputItem:
        """The SDK's ``function_call_output`` for the tool's own return value.

        Notices and inline-delivered messages are not part of it: on the SDK path they
        are separate input items, and the mirror already holds the messages.
        """
        output = ItemHelpers._convert_tool_output(record.output)  # SDK's own conversion
        raw = {"type": "function_call_output", "call_id": record.call_id, "output": output}
        return ToolCallOutputItem(
            agent=self._agent, raw_item=cast("Any", raw), output=record.output
        )

    @staticmethod
    def created(item: Any) -> RunItemStreamEvent:
        name = {
            "message_output_item": "message_output_created",
            "tool_call_item": "tool_called",
            "tool_call_output_item": "tool_output",
        }[item.type]
        return RunItemStreamEvent(name=cast("Any", name), item=item)

    @staticmethod
    def mirror_item(item: Any) -> TResponseInputItem:
        """The session (replay) form of a run item."""
        return cast("TResponseInputItem", item.to_input_item())


def _image_block(url: str) -> dict[str, Any] | None:
    match = _DATA_URL_RE.match(url)
    if match is None:
        return None
    return {
        "type": "image",
        "source": {"type": "base64", "media_type": match["mime"], "data": match["data"]},
    }


def user_content_blocks(item: Any) -> list[dict[str, Any]]:
    """Anthropic content blocks for one SDK input item, keeping Strix's exact strings."""
    if isinstance(item, str):
        return [{"type": "text", "text": item}] if item else []
    if not isinstance(item, dict):
        return [{"type": "text", "text": str(item)}]
    content = item.get("content")
    if isinstance(content, str):
        return [{"type": "text", "text": content}] if content else []
    blocks: list[dict[str, Any]] = []
    for part in content if isinstance(content, list) else []:
        if not isinstance(part, dict):
            continue
        kind = part.get("type")
        if kind in {"input_text", "text", "output_text"}:
            text = part.get("text")
            if isinstance(text, str) and text:
                blocks.append({"type": "text", "text": text})
        elif kind == "input_image":
            url = part.get("image_url")
            image = _image_block(url) if isinstance(url, str) else None
            blocks.append(image or {"type": "text", "text": f"[image: {url or 'unavailable'}]"})
    return blocks
