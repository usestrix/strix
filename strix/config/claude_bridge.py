"""Pure translation between Strix's Agents-SDK I/O and ``claude -p`` structured output.

No subprocess, no network, this module is a function of bytes to objects, so it
tests against recorded ``claude -p`` transcripts with no live calls.

The contract with Claude Code (driven via ``--input-format stream-json``,
``--system-prompt-file``, ``--json-schema`` and ``--tools ""``): everything that
is fixed for an agent (its instructions, the tool descriptions, the task
instruction) goes in the system prompt, and the conversation history goes in a
single ``user`` message whose ``content`` is an ordered list of blocks, one text
run per step with the images tools returned in place. The split is what makes
prompt caching work, see :func:`build_history`. Claude Code replies with exactly

    {"text": "<assistant prose>", "tool_calls": [{"name": ..., "arguments": {...}}, ...]}

in the terminal ``result`` line's ``structured_output``. We fold that back into
a :class:`ModelResponse` carrying an assistant message plus one
``ResponseFunctionToolCall`` per requested call.
"""

from __future__ import annotations

import json
import logging
import math
from typing import TYPE_CHECKING, Any, cast
from uuid import uuid4

from agents.items import ModelResponse
from agents.usage import Usage
from openai.types.responses import (
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)
from openai.types.responses.response_usage import InputTokensDetails, OutputTokensDetails


if TYPE_CHECKING:
    from collections.abc import Iterable

    from agents.items import TResponseInputItem
    from agents.tool import Tool


logger = logging.getLogger(__name__)

# Schema handed to ``claude --json-schema``; the model's reply is forced into it.
RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "text": {
            "type": "string",
            "description": "A short operator-facing note on what this step does.",
        },
        "tool_calls": {
            "type": "array",
            "description": "Tools to run this step. Empty when the task is complete.",
            "items": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "arguments": {"type": "object"},
                },
                "required": ["name", "arguments"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["text", "tool_calls"],
    "additionalProperties": False,
}


# The synthetic tool Claude Code uses to deliver ``--json-schema`` output. With
# ``--tools ""`` it is the only real tool in the session.
_STRUCTURED_OUTPUT_TOOL = "StructuredOutput"

# Key under which parse_transcript stashes native tool_use calls on the result.
# Deep in a long context a model can call Strix's tools as NATIVE tool_use blocks
# instead of listing them in the envelope's tool_calls. Claude Code answers each
# with a real "No such tool available" error and the model retries inside the
# same ``claude -p`` process (one run spent 1.5M and 3.1M input tokens on two such
# turns), then reports its tools as broken. Strix only reads the terminal result,
# so without this the calls are lost and the errors are invisible.
NATIVE_CALLS_KEY = "_strix_native_tool_calls"

# Key under which parse_transcript stashes the turn's latest ``rate_limit_info``
# (subscription window status, utilization and reset times). ``claude_quota``
# reads it to tell a usage-limit refusal from other errors and to time the wait.
RATE_LIMIT_KEY = "_strix_rate_limit_info"


class ClaudeStreamError(RuntimeError):
    """A ``claude -p`` turn failed. ``status_code`` classifies it for the retry policy."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


# --------------------------------------------------------------------------- #
# Request encoding: Strix instructions + tools -> system prompt,
#                   Strix history -> one stream-json user message
# --------------------------------------------------------------------------- #
#
# Anthropic's prompt cache matches byte-identical prefixes, and it only looks
# for one at content-block boundaries (roughly the last 20 blocks before a
# breakpoint). So the request for turn N has to be a block-for-block prefix of
# the request for turn N+1, or every turn rewrites the cache from the first byte
# that moved. Two rules follow:
#
# * Nothing fixed may come after the history. The tool list and the task
#   instruction used to close the user message, in the same text block as the
#   history, which put new history in front of them every turn. They live in the
#   system prompt now, ahead of everything that grows.
# * History that has been sent must keep its block boundaries. Each step is its
#   own text block, so a later turn only appends blocks and never rewrites one.


def build_system_prompt(
    system_instructions: str | None,
    tools: list[Tool],
    *,
    parallel_tool_calls: bool = True,
) -> str:
    """Everything fixed for an agent: its instructions, its tools and the task.

    Travels via ``--system-prompt-file``, so it is a stable cached prefix that
    the growing history in :func:`build_message` never displaces.
    """
    sections: list[str] = []
    if system_instructions and system_instructions.strip():
        sections.append(system_instructions.strip())
    tool_block = _render_tools(tools)
    if tool_block:
        sections.append(tool_block)
    sections.append(_task_section(tools=bool(tool_block), parallel=parallel_tool_calls))
    return "\n\n".join(sections)


def build_message(
    input: str | list[TResponseInputItem],  # noqa: A002
) -> dict[str, Any]:
    """The ``stream-json`` user message carrying the history to ``claude -p`` on stdin."""
    return {"type": "user", "message": {"role": "user", "content": build_history(input)}}


_HISTORY_HEADER = "# Conversation\n\n"


def build_history(
    input: str | list[TResponseInputItem],  # noqa: A002
) -> list[dict[str, Any]]:
    """The history as content blocks: one text run per step, images in place.

    A step is a message, or an assistant message followed by the tool calls it
    made, plus those calls' results. Every step gets its own text block (more
    when a tool returned images, which stay where they occurred), and the
    separator between two steps opens the later one. A history that grows by a
    step therefore only appends blocks: the blocks of request N are a prefix of
    those of request N+1, which is what lets the cache read everything already
    sent instead of rewriting it.
    """
    if isinstance(input, str):
        return _coalesce([_HISTORY_HEADER + input])
    content: list[dict[str, Any]] = []
    for step in _steps([_as_dict(item) for item in input]):
        segments: list[Any] = []
        for item in step:
            rendered = _render_item(item)
            if not rendered:
                continue
            if segments:
                segments.append("\n\n")
            segments.extend(rendered)
        # A step can render to nothing (reasoning items are opaque). It gets no
        # block and no separator, so it leaves no trace in the layout.
        if not _coalesce(segments, allow_empty=True):
            continue
        lead = "\n\n" if content else _HISTORY_HEADER
        content.extend(_coalesce([lead, *segments]))
    return content or _coalesce([_HISTORY_HEADER + "(no prior messages)"])


def _steps(items: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """``items`` grouped into steps, in order."""
    steps: list[list[dict[str, Any]]] = []
    previous: dict[str, Any] | None = None
    for item in items:
        if not steps or _starts_turn(item, previous):
            steps.append([])
        steps[-1].append(item)
        previous = item
    return steps


def _item_kind(item: dict[str, Any]) -> str:
    """What a history item is: ``message:<role>``, ``call``, ``output``, ``reasoning``, ``other``.

    The same classification :func:`_render_item` renders by.
    """
    itype = item.get("type")
    if itype in {"function_call", None} and item.get("name") and "arguments" in item:
        return "call"
    if itype == "function_call_output" or ("call_id" in item and "output" in item):
        return "output"
    if itype == "reasoning":
        return "reasoning"
    role = item.get("role")
    if role or itype == "message":
        return f"message:{role or 'message'}"
    return "other"


def _starts_turn(item: dict[str, Any], previous: dict[str, Any] | None) -> bool:
    """Whether ``item`` opens a new step rather than joining ``previous``'s.

    A tool result never does: it belongs with the call it answers. A tool call
    joins the assistant message that made it and the calls made alongside it,
    and opens a step otherwise. Anything else opens one.

    The boundaries only depend on an item and the one before it, never on what
    comes later, so appending to the history cannot move a boundary already sent.
    """
    kind = _item_kind(item)
    if kind == "output":
        return False
    if kind == "call":
        return previous is None or _item_kind(previous) not in {"call", "message:assistant"}
    return True


def _task_section(*, tools: bool, parallel: bool = True) -> str:
    """Closing instruction. A tool-less turn is a plain completion, not an agent step.

    Strix calls this backend two ways: agent turns, which carry tools and must
    reply in the ``{text, tool_calls}`` schema, and one-shot completions with
    ``tools=[]`` (deduplication, preflight) whose callers parse the reply
    themselves. Handing the second kind the agent framing makes the model narrate
    a "step" instead of answering, which is why dedupe could never find the JSON
    object it asked for.
    """
    if not tools:
        return (
            "# Your task\n\n"
            "Answer the request in the user message directly. Reply with the answer "
            "itself and nothing else, in exactly the format the instructions ask for."
        )
    # parallel_tool_calls=False is what every other Strix route sends its
    # provider, so say the same thing here rather than diverging by omission.
    how_many = (
        "Request only tools you need this step"
        if parallel
        else "Request at most one tool this step"
    )
    return (
        "# Your task\n\n"
        "Produce the next single assistant step. Put your narration in `text`. "
        "To act, list the tools to run in `tool_calls` using the exact names and "
        f"argument shapes listed above. {how_many}; leave "
        "`tool_calls` empty when no action is needed or the task is done."
    )


def _render_tools(tools: list[Tool]) -> str:
    lines: list[str] = []
    for tool in tools:
        name = getattr(tool, "name", None)
        if not name:
            continue
        description = (getattr(tool, "description", "") or "").strip()
        schema = getattr(tool, "params_json_schema", None)
        entry = f"## {name}\n{description}".rstrip()
        if schema is not None:
            entry += "\nArguments (JSON Schema): " + json.dumps(schema, separators=(",", ":"))
        lines.append(entry)
    if not lines:
        return ""
    return "# Available tools\n\n" + "\n\n".join(lines)


def _coalesce(segments: list[Any], *, allow_empty: bool = False) -> list[dict[str, Any]]:
    """Fold a segment stream (text runs and image blocks) into API content blocks.

    Consecutive text merges into one block and images stay separate, so a step
    is a single text block unless a tool returned an image inside it. A
    whitespace-only run is dropped: the API rejects an empty text block. When
    nothing is left the result is a placeholder block, since the API rejects an
    empty message too, or an empty list with ``allow_empty``.
    """
    content: list[dict[str, Any]] = []
    buffer: list[str] = []

    def flush() -> None:
        text = "".join(buffer)
        buffer.clear()
        if text.strip():
            content.append({"type": "text", "text": text})

    for segment in segments:
        if isinstance(segment, str):
            buffer.append(segment)
            continue
        flush()
        content.append(cast("dict[str, Any]", segment))
    flush()
    if content or allow_empty:
        return content
    return [{"type": "text", "text": "(no content)"}]


def _as_dict(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        return cast("dict[str, Any]", item)
    dump = getattr(item, "model_dump", None)
    if callable(dump):
        result = dump()
        if isinstance(result, dict):
            return cast("dict[str, Any]", result)
    return {}


def _render_item(item: dict[str, Any]) -> list[Any]:
    """One history item as segments, or an empty list when there is nothing to replay."""
    itype = item.get("type")
    role = item.get("role")

    if itype in {"function_call", None} and item.get("name") and "arguments" in item:
        args = item.get("arguments")
        args_str = args if isinstance(args, str) else json.dumps(args)
        return [f"[assistant tool call] {item['name']}({args_str})"]

    if itype == "function_call_output" or ("call_id" in item and "output" in item):
        return _prefixed("[tool result] ", _content_segments(item.get("output")))

    if itype == "reasoning":
        return []  # opaque; nothing useful to replay

    if role or itype == "message":
        speaker = str(role or "message").capitalize()
        return _prefixed(f"{speaker}: ", _content_segments(item.get("content")))

    return []


def _prefixed(prefix: str, segments: list[Any]) -> list[Any]:
    """``segments`` behind a label, merged into the first run when that run is text."""
    if segments and isinstance(segments[0], str):
        return [prefix + segments[0], *segments[1:]]
    return [prefix, *segments]


# The block types the rest of Strix already treats as images: llm/compaction.py
# and interface/tui/live_view.py match on exactly these, core/sessions.py on the
# input_image the SDK's sandbox tools emit. Matching a stray ``image_url`` or
# ``source`` key instead swallows any text block that happens to carry one.
_IMAGE_BLOCK_TYPES = frozenset({"image", "image_url", "input_image", "output_image"})

_IMAGE_LABEL = "[image returned by tool]"
_IMAGE_MARKER = "[image returned by tool, not readable by this backend]"

# What the Anthropic content-block API accepts inline.
_IMAGE_MEDIA_TYPES = frozenset({"image/jpeg", "image/png", "image/gif", "image/webp"})
# A single image is rejected above roughly 5MB encoded. Strix keeps only
# STRIX_MAX_CONTEXT_IMAGES (default 3) live per context, which bounds a turn.
_MAX_IMAGE_B64_CHARS = 5 * 1024 * 1024


def _content_segments(content: Any) -> list[Any]:
    if content is None:
        return []
    if isinstance(content, str):
        return [content]
    if isinstance(content, list):
        return _block_segments(content)
    return [json.dumps(content)]


def _block_segments(blocks: Any) -> list[Any]:
    """A content-block list as segments, carrying its images through in place."""
    segments: list[Any] = []
    for block in blocks:
        rendered = _one_block(_as_dict(block))
        if not rendered:
            continue
        if segments:
            segments.append("\n")
        segments.extend(rendered)
    return segments


def _one_block(block: dict[str, Any]) -> list[Any]:
    if _is_image_block(block):
        image = _image_block(block)
        if image is None:
            # Carrying it is not possible (remote URL, unsupported media type,
            # oversized). Say so rather than dropping it silently, so the model
            # does not narrate having inspected a screenshot it never received.
            return [_IMAGE_MARKER]
        return [_IMAGE_LABEL, image]
    text = block.get("text") or block.get("output") or block.get("content")
    if isinstance(text, str):
        return [text]
    if text is not None:
        return [json.dumps(text)]
    return []


def _is_image_block(block: dict[str, Any]) -> bool:
    return str(block.get("type") or "").lower() in _IMAGE_BLOCK_TYPES


def _image_block(block: dict[str, Any]) -> dict[str, Any] | None:
    """The block as an Anthropic inline image, or None when it cannot be carried.

    Only inline bytes travel. A remote-URL image is deliberately refused: handing
    Anthropic a URL makes their servers fetch it, which on a pentest run would
    mean reaching into the target's network from outside. Every image Strix
    itself produces (the browser tool, the MCP client) is already a ``data:`` URL.
    """
    source = block.get("source")
    if isinstance(source, dict):
        return _inline_image(cast("dict[str, Any]", source))
    url = block.get("image_url")
    if isinstance(url, dict):
        url = cast("dict[str, Any]", url).get("url")
    if isinstance(url, str) and url.startswith("data:"):
        return _inline_image(_parse_data_url(url))
    return None


def _parse_data_url(url: str) -> dict[str, Any]:
    """``data:image/png;base64,AAA`` as a base64 source (empty dict when malformed)."""
    header, separator, data = url.partition(",")
    if not separator or ";base64" not in header.lower():
        return {}
    media_type = header[len("data:") :].split(";", 1)[0].strip().lower()
    return {"type": "base64", "media_type": media_type, "data": data}


def _inline_image(source: dict[str, Any]) -> dict[str, Any] | None:
    if str(source.get("type") or "").lower() != "base64":
        return None
    media_type = str(source.get("media_type") or "").lower()
    data = source.get("data")
    if media_type not in _IMAGE_MEDIA_TYPES or not isinstance(data, str) or not data:
        logger.debug("image block dropped: media_type %r", media_type)
        return None
    if len(data) > _MAX_IMAGE_B64_CHARS:
        logger.debug("image block dropped: %d encoded bytes", len(data))
        return None
    return {"type": "image", "source": {"type": "base64", "media_type": media_type, "data": data}}


def _flatten_text(content: Any) -> str:
    """Just the prose in ``content``; an image contributes its marker instead."""
    return "".join(
        segment if isinstance(segment, str) else _IMAGE_MARKER
        for segment in _content_segments(content)
    )


# --------------------------------------------------------------------------- #
# Response decoding: claude -p transcript -> one Strix turn
# --------------------------------------------------------------------------- #


def parse_transcript(lines: Iterable[str]) -> dict[str, Any]:
    """Return the terminal ``result`` event from a stream-json transcript.

    Non-JSON lines (Claude Code prints occasional diagnostics to stdout) are
    skipped. Raises :class:`ClaudeStreamError` if no ``result`` line is present.
    The latest assistant message's native tool calls, if any, are attached under
    :data:`NATIVE_CALLS_KEY` for :func:`decode_result` to salvage, and the latest
    ``rate_limit_event``'s info under :data:`RATE_LIMIT_KEY`.
    """
    result: dict[str, Any] | None = None
    native_calls: list[dict[str, Any]] = []
    rate_limit: dict[str, Any] | None = None
    for raw in lines:
        text = raw.strip()
        if not text:
            continue
        try:
            event = json.loads(text)
        except json.JSONDecodeError:
            logger.debug("skipping non-JSON claude -p line: %.120s", text)
            continue
        if isinstance(event, dict):
            event_dict = cast("dict[str, Any]", event)
            if event_dict.get("type") == "result":
                result = event_dict
            elif event_dict.get("type") == "assistant":
                calls = _native_tool_uses(event_dict)
                if calls:
                    native_calls = calls
            elif event_dict.get("type") == "rate_limit_event":
                info = event_dict.get("rate_limit_info")
                if isinstance(info, dict):
                    rate_limit = cast("dict[str, Any]", info)
    if result is None:
        raise ClaudeStreamError("claude -p produced no result event")
    if native_calls:
        result[NATIVE_CALLS_KEY] = native_calls
    if rate_limit is not None:
        result[RATE_LIMIT_KEY] = rate_limit
    return result


def _native_tool_uses(event: dict[str, Any]) -> list[dict[str, Any]]:
    """The non-StructuredOutput tool_use blocks in one assistant event."""
    message = _as_dict(event.get("message"))
    calls: list[dict[str, Any]] = []
    for block in cast("list[Any]", message.get("content") or []):
        block_dict = _as_dict(block)
        if block_dict.get("type") != "tool_use":
            continue
        name = str(block_dict.get("name") or "")
        if name and name != _STRUCTURED_OUTPUT_TOOL:
            calls.append({"name": name, "arguments": block_dict.get("input")})
    return calls


def _is_max_turns(result: dict[str, Any]) -> bool:
    return "max_turns" in str(result.get("subtype") or "")


def _salvageable(result: dict[str, Any], tool_names: frozenset[str] | None) -> list[Any]:
    """Native calls worth running: only names Strix registered, when it said which."""
    calls = cast("list[Any]", result.get(NATIVE_CALLS_KEY) or [])
    return [
        call
        for call in calls
        if tool_names is None
        or _strip_namespace(str(_as_dict(call).get("name") or "")) in tool_names
    ]


def decode_result(
    result: dict[str, Any], tool_names: frozenset[str] | None = None
) -> ModelResponse:
    """Fold a terminal ``result`` event into a :class:`ModelResponse`.

    Raises :class:`ClaudeStreamError` on an error result, tagging rate-limit and
    overload failures with a retryable status code. When the envelope carries no
    tool calls but the model called registered Strix tools natively, those calls
    are salvaged and run as if the envelope had listed them; a turn cut off by
    ``--max-turns`` is salvaged the same way before it is treated as an error.
    """
    salvage = _salvageable(result, tool_names)
    if _is_max_turns(result):
        if not salvage:
            # Untagged, so the statusless retry runs it again from scratch: the
            # loop is inside this one process and a fresh one usually clears it.
            raise ClaudeStreamError("claude -p hit --max-turns with no salvageable tool call")
        logger.warning(
            "claude -p hit --max-turns after native tool calls; salvaging %s",
            [_as_dict(call).get("name") for call in salvage],
        )
        payload: dict[str, Any] = {"text": "", "tool_calls": salvage}
    elif result.get("is_error"):
        status = _error_status(result)
        message = _flatten_text(result.get("result")) or result.get("subtype") or "claude -p error"
        raise ClaudeStreamError(str(message), status_code=status)
    else:
        payload = _structured_payload(result)
        if salvage and not payload.get("tool_calls"):
            logger.warning(
                "claude -p reply had no envelope tool_calls but native calls %s; salvaging",
                [_as_dict(call).get("name") for call in salvage],
            )
            payload = {**payload, "tool_calls": salvage}
    output: list[Any] = []

    text = str(payload.get("text") or "")
    if text:
        output.append(
            ResponseOutputMessage(
                id=f"msg_{uuid4().hex}",
                content=[ResponseOutputText(annotations=[], text=text, type="output_text")],
                role="assistant",
                status="completed",
                type="message",
            )
        )

    for call in cast("list[Any]", payload.get("tool_calls") or []):
        call_dict = _as_dict(call)
        name = _strip_namespace(str(call_dict.get("name") or ""))
        if not name:
            continue
        arguments = call_dict.get("arguments")
        call_id = f"call_{uuid4().hex}"
        output.append(
            ResponseFunctionToolCall(
                arguments=arguments if isinstance(arguments, str) else json.dumps(arguments or {}),
                call_id=call_id,
                name=name,
                type="function_call",
                id=call_id,
            )
        )

    return ModelResponse(
        output=output,
        usage=_decode_usage(result.get("usage")),
        response_id=result.get("session_id"),
    )


def _structured_payload(result: dict[str, Any]) -> dict[str, Any]:
    payload = result.get("structured_output")
    if isinstance(payload, dict):
        return cast("dict[str, Any]", payload)
    # Fall back to parsing the `result` string when structured_output is absent.
    raw = result.get("result")
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {"text": raw, "tool_calls": []}
        # Only a reply shaped like RESULT_SCHEMA is our envelope. A tool-less turn
        # returns the caller's own answer, which is frequently a JSON object of its
        # own (dedupe asks for one); treating that as the envelope would read its
        # missing "text" key as an empty response and discard the answer.
        if isinstance(parsed, dict) and ("text" in parsed or "tool_calls" in parsed):
            return cast("dict[str, Any]", parsed)
        return {"text": raw, "tool_calls": []}
    return {"text": "", "tool_calls": []}


def _strip_namespace(name: str) -> str:
    # If an MCP-based transport ever surfaces prefixed names (mcp__strix__shell),
    # the run loop only knows the bare tool name it registered.
    if name.startswith("mcp__"):
        return name.rsplit("__", 1)[-1]
    return name


# Phrases Claude Code uses when the account may not run inference on the plan at
# all -- an org policy, a plan change, or revoked entitlement. Observed verbatim:
# "Your organization has disabled Claude subscription access for Claude Code -
#  Use an Anthropic API key instead, or ask your admin to enable access".
_ENTITLEMENT_MARKERS = (
    "subscription access for claude code",
    "disabled claude subscription access",
    "use an anthropic api key instead",
)


# A context overflow the CLI reports without a status. Left untagged it reaches
# the statusless-retry fallback, which spends five full-context turns on it
# before the runner ever gets to compact and retry, which is the only thing that
# can actually clear it. Every other route sees a typed 400 here and skips
# straight to that recovery. ``llm/compaction.py`` holds the authoritative
# marker list; these are the phrasings this transport can surface untagged.
_OVERFLOW_MARKERS = (
    "prompt is too long",
    "input is too long",
    "context length",
    "context window",
    "too many tokens",
)


def _error_status(result: dict[str, Any]) -> int | None:
    explicit = result.get("api_error_status")
    if isinstance(explicit, bool):
        # bool is an int subclass; a True here is not a status code.
        explicit = None
    if isinstance(explicit, int):
        return explicit
    haystack = f"{result.get('result', '')} {result.get('subtype', '')}".lower()
    if any(marker in haystack for marker in _ENTITLEMENT_MARKERS):
        # 403, so the run stops instead of retrying. These arrive with no
        # api_error_status, and an untagged error hits the statusless fallback --
        # five attempts with 2s..90s backoff, per turn, per agent, for something
        # a second attempt cannot clear.
        return 403
    if "429" in haystack or "rate limit" in haystack or "rate_limit" in haystack:
        return 429
    if "overloaded" in haystack or "529" in haystack:
        return 529
    if any(marker in haystack for marker in _OVERFLOW_MARKERS):
        # 400, which no retry policy lists and which compaction recognises, so the
        # turn goes straight to compact-and-retry.
        return 400
    return None


def _finite_number(value: Any) -> float | None:
    """``value`` as a float when it is a real, finite number, else None.

    Everything here is decoded from CLI stdout, and ``json.loads`` accepts the
    non-standard ``Infinity``/``NaN`` literals, so a malformed field would
    otherwise reach the accounting layer as an unusable float. ``bool`` is
    excluded explicitly because it is an ``int`` subclass.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _token_count(data: dict[str, Any], key: str) -> int:
    """Non-negative token count for ``key``, tolerating a malformed payload.

    A field that is missing, null, or not a finite number degrades to zero: a
    usage block Strix cannot read is a reporting problem, not a reason to fail an
    agent turn that already succeeded. A value that is present but unreadable is
    logged, so a wire-format change shows up as something other than silence.
    """
    raw = data.get(key)
    number = _finite_number(raw)
    if number is None:
        if raw is not None:
            logger.debug("unreadable claude -p usage field %s: %r", key, raw)
        return 0
    return max(0, int(number))


def _thinking_tokens(data: dict[str, Any]) -> int:
    """Extended-thinking tokens, which Anthropic nests under output_tokens_details."""
    details = data.get("output_tokens_details")
    if not isinstance(details, dict):
        return 0
    return _token_count(cast("dict[str, Any]", details), "thinking_tokens")


def _decode_usage(raw: Any) -> Usage:
    data: dict[str, Any] = cast("dict[str, Any]", raw) if isinstance(raw, dict) else {}
    cached = _token_count(data, "cache_read_input_tokens")
    cache_write = _token_count(data, "cache_creation_input_tokens")
    # Anthropic reports input_tokens EXCLUDING both cache counters. Every other
    # Strix route normalizes through LiteLLM, whose Anthropic transformation does
    # `prompt_tokens += cache_creation_input_tokens + cache_read_input_tokens`, so
    # reporting the bare number here undercounts a cache-heavy turn by orders of
    # magnitude (a real turn measured 143 tokens against an actual 7396) and
    # starves the budget guard on a metered session.
    input_tokens = _token_count(data, "input_tokens") + cached + cache_write
    output_tokens = _token_count(data, "output_tokens")
    return Usage(
        requests=1,
        input_tokens=input_tokens,
        input_tokens_details=InputTokensDetails(
            cached_tokens=cached, cache_write_tokens=cache_write
        ),
        output_tokens=output_tokens,
        output_tokens_details=OutputTokensDetails(reasoning_tokens=_thinking_tokens(data)),
        # Derived, never read back from the payload: a `total_tokens` the CLI
        # supplied would carry Anthropic's cache-excluding semantics and reopen
        # the same undercount.
        total_tokens=input_tokens + output_tokens,
    )


def result_cost(result: dict[str, Any]) -> float | None:
    """The dollar cost Claude Code computed for this turn, or None.

    Authoritative in a way a local estimate is not: the CLI prices every model the
    turn touched (it may dispatch a cheaper side model of its own) at that model's
    real rate, whereas Strix would have to guess a single rate from a
    ``claude-code/<slug>`` name LiteLLM does not carry a first-party price for.

    On a subscription the ledger discards this; on an API-key session it is the
    charge the budget guard has to see, so an unreadable value must read as
    "nothing to record" rather than reach the guard.
    """
    cost = _finite_number(result.get("total_cost_usd"))
    return cost if cost is not None and cost > 0 else None
