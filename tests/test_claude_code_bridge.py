"""Bridge translation, exercised against recorded ``claude -p`` transcripts."""

from __future__ import annotations

import inspect
import itertools
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, cast

import pytest
from openai.types.responses import (
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)

from strix.config import claude_bridge


if TYPE_CHECKING:
    from agents.items import ModelResponse, TResponseInputItem
    from agents.tool import Tool


FIXTURES = Path(__file__).parent / "fixtures" / "claude_code"


def _tool_output(blocks: list[dict[str, Any]]) -> TResponseInputItem:
    """A ``function_call_output`` whose output is a list of raw content blocks.

    The SDK's ``FunctionCallOutput`` TypedDict declares ``output`` as a plain
    string, so a block list has to be cast in; the runtime item really does carry
    one when a tool returns mixed text and images.
    """
    return cast(
        "TResponseInputItem",
        {"type": "function_call_output", "call_id": "c1", "output": blocks},
    )


def _fixture(name: str) -> dict[str, Any]:
    lines = (FIXTURES / name).read_text(encoding="utf-8").split("\n")
    return claude_bridge.parse_transcript(lines)


def _decode(name: str) -> ModelResponse:
    return claude_bridge.decode_result(_fixture(name))


def _assistant_text(response: ModelResponse) -> str:
    """The assistant prose from a decoded turn, narrowed out of the output union."""
    message = response.output[0]
    assert isinstance(message, ResponseOutputMessage)
    block = message.content[0]
    assert isinstance(block, ResponseOutputText)
    return block.text


def _tool_calls(response: ModelResponse) -> list[ResponseFunctionToolCall]:
    """Just the function calls, narrowed out of the output union."""
    return [item for item in response.output if isinstance(item, ResponseFunctionToolCall)]


def test_decode_simple_text() -> None:
    response = _decode("simple_text.jsonl")
    assert len(response.output) == 1
    assert _assistant_text(response).startswith("Reconnaissance complete")
    # input_tokens folds both cache counters in, matching what LiteLLM's Anthropic
    # transformation reports for the same model on the metered route: 1200 raw
    # + 29225 cache reads + 24303 cache writes.
    assert response.usage.input_tokens == 54_728
    assert response.usage.output_tokens == 45
    assert response.usage.total_tokens == 54_773
    assert response.usage.input_tokens_details.cached_tokens == 29225
    assert response.usage.input_tokens_details.cache_write_tokens == 24303


def test_usage_folds_cache_tokens_like_litellm() -> None:
    # Regression guard for a ~50x undercount, with the numbers taken from a real
    # `claude -p` turn: Anthropic excludes both cache counters from input_tokens,
    # and litellm's Anthropic transformation folds them back in. A turn on
    # claude-code/ must report what the same turn on anthropic/ would.
    raw = {
        "is_error": False,
        "structured_output": {"text": "ok", "tool_calls": []},
        "usage": {
            "input_tokens": 3,
            "cache_creation_input_tokens": 7253,
            "cache_read_input_tokens": 0,
            "output_tokens": 140,
            "output_tokens_details": {"thinking_tokens": 36},
        },
    }
    usage = claude_bridge.decode_result(raw).usage
    assert usage.input_tokens == 7256
    assert usage.total_tokens == 7396
    assert usage.output_tokens_details.reasoning_tokens == 36


def test_usage_ignores_a_cache_excluding_total_tokens() -> None:
    # A `total_tokens` supplied by the CLI would carry Anthropic's cache-excluding
    # meaning; honouring it reopens exactly the undercount the fold closes.
    raw = {
        "is_error": False,
        "structured_output": {"text": "", "tool_calls": []},
        "usage": {
            "input_tokens": 10,
            "cache_read_input_tokens": 990,
            "output_tokens": 5,
            "total_tokens": 15,
        },
    }
    assert claude_bridge.decode_result(raw).usage.total_tokens == 1005


def test_usage_survives_a_malformed_payload() -> None:
    # The usage block is CLI stdout, so it is untrusted input. An unreadable field
    # must degrade to zero rather than fail a turn that already produced a valid
    # result -- `int("not a number")` would raise straight through the run loop.
    raw = {
        "is_error": False,
        "structured_output": {"text": "ok", "tool_calls": []},
        "usage": {
            "input_tokens": "not a number",
            "cache_read_input_tokens": {"nested": 1},
            "cache_creation_input_tokens": float("nan"),
            "output_tokens": -5,
        },
    }
    usage = claude_bridge.decode_result(raw).usage
    assert usage.input_tokens == 0
    assert usage.output_tokens == 0
    assert usage.total_tokens == 0


def test_result_cost_rejects_non_finite_values() -> None:
    # json.loads accepts the non-standard `Infinity` and `NaN` literals, and an
    # infinite cost handed to the ledger would trip the budget guard permanently.
    assert claude_bridge.result_cost({"total_cost_usd": float("inf")}) is None
    assert claude_bridge.result_cost({"total_cost_usd": float("nan")}) is None


def test_result_cost_reads_the_cli_total() -> None:
    assert claude_bridge.result_cost({"total_cost_usd": 0.046686}) == pytest.approx(0.046686)
    # Absent, zero, or non-numeric means "nothing to record", not "free".
    assert claude_bridge.result_cost({}) is None
    assert claude_bridge.result_cost({"total_cost_usd": 0}) is None
    assert claude_bridge.result_cost({"total_cost_usd": "0.15"}) is None
    # bool is an int subclass; True must not read as a $1 charge.
    assert claude_bridge.result_cost({"total_cost_usd": True}) is None


def test_decode_tool_request() -> None:
    response = _decode("tool_request.jsonl")
    calls = _tool_calls(response)
    assert [c.name for c in calls] == ["shell", "browser"]
    assert json.loads(calls[0].arguments) == {"command": "nmap -sV 10.0.0.1"}
    # Every emitted call gets a stable id shared between id and call_id.
    assert calls[0].call_id == calls[0].id
    assert calls[0].call_id != calls[1].call_id


def test_decode_skips_non_json_lines() -> None:
    response = _decode("noisy.jsonl")
    assert _assistant_text(response) == "done"


def test_decode_rate_limit_raises_retryable() -> None:
    with pytest.raises(claude_bridge.ClaudeStreamError) as excinfo:
        _decode("error_ratelimit.jsonl")
    assert excinfo.value.status_code == 429


def test_missing_result_line_raises() -> None:
    with pytest.raises(claude_bridge.ClaudeStreamError):
        claude_bridge.parse_transcript(['{"type": "system", "subtype": "init"}'])


def test_entitlement_error_is_not_retryable() -> None:
    # Observed verbatim on a Max account whose org had Claude Code subscription
    # access turned off. It arrives with no api_error_status, so an untagged error
    # would hit the statusless retry fallback: five attempts with 2s..90s backoff,
    # per turn, per agent, for something a second attempt cannot clear.
    result = {
        "is_error": True,
        "subtype": "success",
        "result": (
            "Your organization has disabled Claude subscription access for Claude Code "
            "- Use an Anthropic API key instead, or ask your admin to enable access"
        ),
    }
    with pytest.raises(claude_bridge.ClaudeStreamError) as excinfo:
        claude_bridge.decode_result(result)
    assert excinfo.value.status_code == 403

    # A transient failure must stay untagged so the statusless fallback still runs.
    assert claude_bridge._error_status({"result": "some transient provider hiccup"}) is None


def test_error_status_inferred_from_message() -> None:
    result = {"is_error": True, "result": "API Error: Overloaded, please retry"}
    with pytest.raises(claude_bridge.ClaudeStreamError) as excinfo:
        claude_bridge.decode_result(result)
    assert excinfo.value.status_code == 529


def test_structured_output_falls_back_to_result_string() -> None:
    result = {
        "type": "result",
        "is_error": False,
        "result": '{"text": "hi", "tool_calls": []}',
        "usage": {"input_tokens": 5, "output_tokens": 1},
    }
    response = claude_bridge.decode_result(result)
    assert _assistant_text(response) == "hi"


def test_mcp_prefixed_tool_names_are_stripped() -> None:
    result = {
        "is_error": False,
        "structured_output": {
            "text": "",
            "tool_calls": [{"name": "mcp__strix__shell", "arguments": {"command": "ls"}}],
        },
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }
    response = claude_bridge.decode_result(result)
    calls = _tool_calls(response)
    assert calls[0].name == "shell"


class _FakeTool:
    name = "shell"
    description = "Run a shell command in the sandbox"
    params_json_schema: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {"command": {"type": "string"}},
    }


def _fake_tools() -> list[Tool]:
    """``_FakeTool`` as the SDK's Tool union; the bridge only duck-types it."""
    return [cast("Tool", _FakeTool())]


def _history(items: Any) -> list[dict[str, Any]]:
    return claude_bridge.build_history(cast("list[TResponseInputItem]", items))


def _history_text(items: Any) -> str:
    """Only the prose of a built history, for assertions about wording."""
    return "".join(block["text"] for block in _history(items) if block["type"] == "text")


def _image_blocks(items: Any) -> list[dict[str, Any]]:
    """Only the image blocks of a built history, in order."""
    return [block for block in _history(items) if block["type"] == "image"]


def _texts(items: Any) -> list[str]:
    """The text of each block of a built history, images shown as ``<image>``."""
    return [block["text"] if block["type"] == "text" else "<image>" for block in _history(items)]


_SCAN_HISTORY: list[dict[str, Any]] = [
    {"role": "user", "content": "scan the target"},
    {"type": "function_call", "name": "shell", "arguments": '{"command": "nmap x"}'},
    {"type": "function_call_output", "call_id": "c1", "output": "22/tcp open"},
]


def test_system_prompt_holds_instructions_tools_and_task() -> None:
    system = claude_bridge.build_system_prompt("You are a pentester.", _fake_tools())
    assert system.startswith("You are a pentester.")
    assert "# Available tools" in system
    assert "## shell" in system
    assert "Run a shell command in the sandbox" in system
    assert "# Your task" in system
    assert "tool_calls" in system  # the task instruction naming the reply shape
    # In that order: the task refers to the tools "listed above".
    assert system.index("You are a pentester.") < system.index("# Available tools")
    assert system.index("# Available tools") < system.index("# Your task")
    assert "argument shapes listed above" in system


def test_message_holds_the_history_and_nothing_fixed() -> None:
    # Fixed text after the history would sit in front of every later turn's new
    # history, so no request could be a prefix of the next one.
    message = claude_bridge.build_message(cast("list[TResponseInputItem]", _SCAN_HISTORY))
    text = "".join(
        block["text"] for block in message["message"]["content"] if block["type"] == "text"
    )
    assert "scan the target" in text
    assert "nmap x" in text
    assert "22/tcp open" in text
    assert "# Available tools" not in text
    assert "Run a shell command in the sandbox" not in text
    assert "# Your task" not in text
    assert "tool_calls" not in text
    assert "# System instructions" not in text


def test_system_prompt_without_instructions_is_tools_and_task() -> None:
    assert claude_bridge.build_system_prompt(None, _fake_tools()).startswith("# Available tools")
    assert claude_bridge.build_system_prompt("  ", []).startswith("# Your task")


def test_toolless_prompt_asks_for_the_answer_not_an_agent_step() -> None:
    # Strix calls this backend two ways. A turn with tools is an agent step and
    # must reply in the {text, tool_calls} envelope; a turn with tools=[] is a
    # one-shot completion (dedupe, preflight) whose caller parses the reply. Give
    # the second kind the agent framing and the model narrates a step instead of
    # answering -- which is why dedupe never found the JSON object it asked for.
    agent_turn = claude_bridge.build_system_prompt("sys", _fake_tools())
    assert "tool_calls" in agent_turn

    completion = claude_bridge.build_system_prompt("Reply with JSON.", [])
    assert "tool_calls" not in completion
    assert "Answer the request in the user message directly" in completion
    # The request is no longer "above" the task: it is in the user message.
    assert "above" not in completion


def test_toolless_reply_keeps_the_callers_own_json() -> None:
    # A one-shot completion answers with the caller's shape, often a JSON object.
    # Reading that as the {text, tool_calls} envelope finds no "text" key and
    # reports an empty response, discarding the answer.
    answer = '{"is_duplicate": false, "duplicate_id": "", "confidence": 0.9}'
    response = claude_bridge.decode_result({"is_error": False, "result": answer})
    assert _assistant_text(response) == answer

    # An actual envelope is still unwrapped.
    enveloped = claude_bridge.decode_result(
        {"is_error": False, "result": '{"text": "hello", "tool_calls": []}'}
    )
    assert _assistant_text(enveloped) == "hello"


def test_string_input_becomes_the_conversation() -> None:
    assert claude_bridge.build_history("just a string") == [
        {"type": "text", "text": "# Conversation\n\njust a string"}
    ]


def test_message_wraps_the_history_as_a_stream_json_user_turn() -> None:
    message = claude_bridge.build_message("hello")
    assert message["type"] == "user"
    assert message["message"]["role"] == "user"
    assert message["message"]["content"] == claude_bridge.build_history("hello")


def test_non_parallel_turn_asks_for_a_single_tool_call() -> None:
    # parallel_tool_calls=False is what every other Strix route sends its provider.
    assert "Request at most one tool" in claude_bridge.build_system_prompt(
        "sys", _fake_tools(), parallel_tool_calls=False
    )
    assert "Request only tools you need" in claude_bridge.build_system_prompt("sys", _fake_tools())


# --- history layout: one block per step, so a longer history only appends ------


def _call(name: str = "shell", arguments: str = "{}", call_id: str = "c1") -> dict[str, Any]:
    return {"type": "function_call", "name": name, "arguments": arguments, "call_id": call_id}


def _output(text: str, call_id: str = "c1") -> dict[str, Any]:
    return {"type": "function_call_output", "call_id": call_id, "output": text}


def _said(role: str, text: str) -> dict[str, Any]:
    return {"role": role, "content": text}


def test_each_message_is_its_own_block() -> None:
    assert _texts([_said("user", "one"), _said("assistant", "two"), _said("user", "three")]) == [
        "# Conversation\n\nUser: one",
        "\n\nAssistant: two",
        "\n\nUser: three",
    ]


def test_an_assistant_step_is_one_block_with_its_calls_and_results() -> None:
    assert _texts(
        [
            _said("user", "scan"),
            _said("assistant", "running two"),
            _call("shell", '{"command": "id"}', "c1"),
            _call("shell", '{"command": "ls"}', "c2"),
            _output("uid=0", "c1"),
            _output("bin", "c2"),
            _said("assistant", "done"),
        ]
    ) == [
        "# Conversation\n\nUser: scan",
        "\n\nAssistant: running two"
        '\n\n[assistant tool call] shell({"command": "id"})'
        '\n\n[assistant tool call] shell({"command": "ls"})'
        "\n\n[tool result] uid=0"
        "\n\n[tool result] bin",
        "\n\nAssistant: done",
    ]


def test_a_call_with_no_assistant_message_starts_its_own_step() -> None:
    # A model often acts without narrating: the call follows a tool result or a
    # user message, not an assistant message, and opens the step itself.
    assert _texts(
        [
            _said("user", "scan"),
            _call(call_id="c1"),
            _output("first", "c1"),
            _call(call_id="c2"),
            _output("second", "c2"),
        ]
    ) == [
        "# Conversation\n\nUser: scan",
        "\n\n[assistant tool call] shell({})\n\n[tool result] first",
        "\n\n[assistant tool call] shell({})\n\n[tool result] second",
    ]


def test_a_call_after_a_non_assistant_message_starts_a_step() -> None:
    blocks = _texts([_said("system", "note"), _call(), _output("ok")])
    assert blocks == [
        "# Conversation\n\nSystem: note",
        "\n\n[assistant tool call] shell({})\n\n[tool result] ok",
    ]


@pytest.mark.parametrize(
    ("item", "kind"),
    [
        (_said("user", "hi"), "message:user"),
        (_said("assistant", "hi"), "message:assistant"),
        ({"type": "message", "content": "hi"}, "message:message"),
        (_call(), "call"),
        ({"name": "shell", "arguments": "{}"}, "call"),
        (_output("ok"), "output"),
        ({"call_id": "c1", "output": "ok"}, "output"),
        ({"type": "reasoning", "summary": []}, "reasoning"),
        ({"type": "something_new"}, "other"),
    ],
)
def test_item_kind(item: dict[str, Any], kind: str) -> None:
    assert claude_bridge._item_kind(item) == kind


@pytest.mark.parametrize(
    ("item", "previous", "starts"),
    [
        # An output never starts a step, whatever precedes it.
        (_output("ok"), _call(), False),
        (_output("ok"), _output("earlier"), False),
        (_output("ok"), _said("user", "hi"), False),
        (_output("ok"), None, False),
        # A call joins the assistant message that made it, and its sibling calls.
        (_call(), _said("assistant", "running"), False),
        (_call(), _call(), False),
        # Otherwise it starts one.
        (_call(), _output("ok"), True),
        (_call(), _said("user", "go"), True),
        (_call(), {"type": "reasoning"}, True),
        (_call(), None, True),
        # Anything else starts one.
        (_said("assistant", "hi"), _output("ok"), True),
        (_said("assistant", "hi"), _said("assistant", "earlier"), True),
        (_said("user", "hi"), _said("assistant", "hi"), True),
        ({"type": "reasoning"}, _output("ok"), True),
    ],
)
def test_starts_turn(item: dict[str, Any], previous: dict[str, Any] | None, starts: bool) -> None:
    assert claude_bridge._starts_turn(item, previous) is starts


def test_a_history_opening_on_a_tool_result_still_renders() -> None:
    # Compaction can leave a result with no call before it. It never starts a
    # step, but there is none to join either, so it gets the first one.
    assert _texts([_output("orphan"), _said("user", "go")]) == [
        "# Conversation\n\n[tool result] orphan",
        "\n\nUser: go",
    ]


def test_steps_that_render_to_nothing_leave_no_block() -> None:
    # Reasoning items are opaque and replay as nothing. An empty text block is
    # rejected by the API, and a stray separator would shift every later block.
    with_reasoning = [
        {"type": "reasoning", "summary": []},
        _said("user", "scan"),
        {"type": "reasoning", "summary": []},
        _call(),
        _output("ok"),
        {"type": "reasoning", "summary": []},
    ]
    without = [_said("user", "scan"), _call(), _output("ok")]
    assert _history(with_reasoning) == _history(without)
    assert all(block["text"].strip() for block in _history(with_reasoning))


def test_an_empty_history_is_still_a_valid_message() -> None:
    expected = [{"type": "text", "text": "# Conversation\n\n(no prior messages)"}]
    assert _history([]) == expected
    assert _history([{"type": "reasoning", "summary": []}]) == expected


def test_coalesce_merges_text_and_keeps_images_separate() -> None:
    image = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "A"}}
    assert claude_bridge._coalesce(["a", "b", image, image, "c", "d"]) == [
        {"type": "text", "text": "ab"},
        image,
        image,
        {"type": "text", "text": "cd"},
    ]


def test_coalesce_of_nothing_is_a_placeholder_unless_empty_is_allowed() -> None:
    assert claude_bridge._coalesce([]) == [{"type": "text", "text": "(no content)"}]
    assert claude_bridge._coalesce(["  ", "\n\n"]) == [{"type": "text", "text": "(no content)"}]
    assert claude_bridge._coalesce([], allow_empty=True) == []
    assert claude_bridge._coalesce(["  ", "\n\n"], allow_empty=True) == []


def _growing_history() -> list[list[dict[str, Any]]]:
    """A run's history as it stands at each successive request."""
    shot = {"type": "input_image", "image_url": "data:image/png;base64,AAAA"}
    steps: list[list[dict[str, Any]]] = [
        [_said("user", "scan the target")],
        # narrated step, one call
        [
            _said("assistant", "starting"),
            _call("shell", '{"command": "id"}', "c1"),
            _output("uid=0", "c1"),
        ],
        # silent step, parallel calls
        [
            _call("shell", '{"command": "ls"}', "c2"),
            _call("shell", '{"command": "ps"}', "c3"),
            _output("bin", "c2"),
            _output("init", "c3"),
        ],
        # reasoning before the message, and a tool that returns an image
        [
            {"type": "reasoning", "summary": []},
            _said("assistant", "looking"),
            _call("browser", "{}", "c4"),
            {
                "type": "function_call_output",
                "call_id": "c4",
                "output": [{"type": "output_text", "text": "page loaded"}, shot],
            },
        ],
        # a notice the harness injects as a user message, then a silent step
        [
            _said("user", "[budget notice]"),
            _call("shell", '{"command": "w"}', "c5"),
            _output("up", "c5"),
        ],
        # a step with prose and no calls
        [_said("assistant", "all done")],
    ]
    requests: list[list[dict[str, Any]]] = []
    history: list[dict[str, Any]] = []
    for step in steps:
        history = [*history, *step]
        requests.append(history)
    return requests


def test_each_request_is_a_block_prefix_of_the_next() -> None:
    # The property the cache depends on. Anthropic matches byte-identical
    # prefixes and only at block boundaries, so request N must reappear, block
    # for block, at the head of request N+1. Then turn N+1 reads everything turn
    # N wrote and writes only the new step.
    requests = [_history(items) for items in _growing_history()]
    for current, following in itertools.pairwise(requests):
        assert len(following) > len(current)
        assert following[: len(current)] == current
    # Serialized the way it goes on the wire, too.
    wire = [json.dumps(blocks)[:-1] for blocks in requests]
    for current, following in itertools.pairwise(wire):
        assert following.startswith(current)


def test_the_system_prompt_does_not_change_as_the_history_grows() -> None:
    # It is built from the instructions and tools alone, so it is the same bytes
    # on every turn of an agent.
    assert claude_bridge.build_system_prompt("sys", _fake_tools()) == (
        claude_bridge.build_system_prompt("sys", _fake_tools())
    )
    assert "input" not in inspect.signature(claude_bridge.build_system_prompt).parameters


def test_image_tool_result_is_carried_as_an_image_block() -> None:
    # The transport sends stream-json, so a browser/visual tool result travels as
    # a real image block beside its text rather than as a placeholder.
    items = [
        _tool_output(
            [
                {"type": "output_text", "text": "page loaded"},
                {"type": "output_image", "image_url": "data:image/png;base64,AAAA"},
            ]
        ),
    ]
    assert "page loaded" in _history_text(items)
    assert _image_blocks(items) == [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}
    ]
    # The base64 payload rides in the image block, never dumped into the prose.
    assert "AAAA" not in _history_text(items)


def test_anthropic_shaped_image_block_is_carried_verbatim() -> None:
    items = [
        _tool_output(
            [
                {
                    "type": "image",
                    "source": {"type": "base64", "media_type": "image/webp", "data": "BBBB"},
                }
            ]
        )
    ]
    assert _image_blocks(items) == [
        {"type": "image", "source": {"type": "base64", "media_type": "image/webp", "data": "BBBB"}}
    ]


def test_images_keep_their_place_in_the_conversation() -> None:
    items = [
        {"role": "user", "content": "look"},
        _tool_output([{"type": "input_image", "image_url": "data:image/png;base64,AAAA"}]),
        {"role": "assistant", "content": "done"},
    ]
    # The image sits between the label of the result that returned it and the
    # next step, not hoisted to the front or the back of the message.
    assert _texts(items) == [
        "# Conversation\n\nUser: look\n\n[tool result] [image returned by tool]",
        "<image>",
        "\n\nAssistant: done",
    ]


@pytest.mark.parametrize(
    "block",
    [
        # A remote URL is refused on purpose: forwarding it would have Anthropic's
        # servers fetch it, which on a pentest run reaches into the target network.
        {"type": "input_image", "image_url": "https://target.internal/shot.png"},
        {"type": "input_image", "image_url": {"url": "https://target.internal/shot.png"}},
        {"type": "image", "source": {"type": "url", "url": "https://target.internal/shot.png"}},
        # Not an image format the API accepts inline.
        {"type": "input_image", "image_url": "data:image/tiff;base64,AAAA"},
        # Malformed data URL.
        {"type": "input_image", "image_url": "data:image/png,AAAA"},
        {"type": "input_image", "image_url": "not-a-url"},
        {"type": "input_image"},
    ],
)
def test_uncarriable_image_is_marked_not_dropped(block: dict[str, Any]) -> None:
    # Whatever cannot travel must still be announced, so the model does not
    # narrate having inspected a screenshot it never received.
    items = [_tool_output([block])]
    assert _image_blocks(items) == []
    assert "not readable by this backend" in _history_text(items)


def test_oversized_image_is_marked_not_carried() -> None:
    huge = "A" * (5 * 1024 * 1024 + 1)
    items = [_tool_output([{"type": "input_image", "image_url": f"data:image/png;base64,{huge}"}])]
    assert _image_blocks(items) == []
    assert "not readable by this backend" in _history_text(items)


def test_non_image_block_with_a_source_key_keeps_its_text() -> None:
    # The marker *replaces* the block it fires on, so a detector keyed on the mere
    # presence of `source` or `image_url` silently deletes real tool output. Match
    # the block type, the way compaction.py / sessions.py / live_view.py already do.
    prompt = _history_text(
        [_tool_output([{"type": "output_text", "text": "see app.py:5", "source": "app.py"}])]
    )
    assert "see app.py:5" in prompt
    assert "image returned by tool" not in prompt


def test_image_blocks_are_detected_by_type() -> None:
    for block_type in ("input_image", "output_image", "image", "image_url"):
        assert claude_bridge._is_image_block({"type": block_type}) is True
    assert claude_bridge._is_image_block({"type": "output_text", "source": "app.py"}) is False
    assert claude_bridge._is_image_block({"type": "input_text", "text": "hi"}) is False


def test_invalid_model_transcript_is_classified_and_surfaced() -> None:
    # Recorded from claude 2.1.251 with a bogus slug: the CLI prints a bracketed
    # diagnostic to stdout before the JSON stream, and reports the failure as a
    # 404 whose wording says neither "not found" nor "invalid".
    result = _fixture("error_invalid_model.jsonl")
    with pytest.raises(claude_bridge.ClaudeStreamError) as exc:
        claude_bridge.decode_result(result)
    assert exc.value.status_code == 404
    assert "issue with the selected model" in str(exc.value)


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        # An untagged overflow becomes a 400: no retry policy lists it and
        # compaction recognises it, so the turn goes straight to compact-and-retry
        # instead of spending five full-context turns first.
        ({"result": "API Error: prompt is too long: 1050000 > 1000000"}, 400),
        ({"result": "input is too long for the context window"}, 400),
        ({"result": "API Error: 429 rate_limit_error"}, 429),
        ({"result": "API Error: Overloaded"}, 529),
        (
            {"result": "Your organization has disabled Claude subscription access for Claude Code"},
            403,
        ),
        ({"result": "something else entirely"}, None),
        # bool is an int subclass, and True is not a status code.
        ({"api_error_status": True, "result": "API Error: Overloaded"}, 529),
        ({"api_error_status": 404, "result": "bad model"}, 404),
    ],
)
def test_error_status_classification(result: dict[str, Any], expected: int | None) -> None:
    assert claude_bridge._error_status(result) == expected


def _native_transcript(result: dict[str, Any], *calls: tuple[str, dict[str, Any]]) -> list[str]:
    """A transcript where the model called tools natively, then ended with ``result``."""
    events: list[dict[str, Any]] = [{"type": "system", "subtype": "init"}]
    for name, arguments in calls:
        events.append(
            {
                "type": "assistant",
                "message": {
                    "content": [
                        {"type": "text", "text": "running it"},
                        {"type": "tool_use", "id": "t1", "name": name, "input": arguments},
                    ]
                },
            }
        )
        events.append(
            {
                "type": "user",
                "message": {
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "t1",
                            "is_error": True,
                            "content": (
                                "<tool_use_error>Error: No such tool available: "
                                f"{name}</tool_use_error>"
                            ),
                        }
                    ]
                },
            }
        )
    events.append({"type": "result", **result})
    return [json.dumps(event) for event in events]


_TOOLS = frozenset({"exec_command", "finish_scan"})


def test_native_tool_calls_are_salvaged_when_the_envelope_has_none() -> None:
    # Observed with claude-opus-4-8 deep in a long scan: the model called Strix
    # tools natively, got real "No such tool available" errors back inside the
    # process, and ended with an envelope that only narrated the "outage".
    lines = _native_transcript(
        {
            "subtype": "success",
            "is_error": False,
            "structured_output": {"text": "Runtime toolset is degraded", "tool_calls": []},
        },
        ("exec_command", {"cmd": "ls"}),
        ("exec_command", {"cmd": "sed -n 1,40p api/handlers.go"}),
    )
    response = claude_bridge.decode_result(claude_bridge.parse_transcript(lines), _TOOLS)
    calls = _tool_calls(response)
    # Only the latest attempt runs, not every retry the model made in the loop.
    assert [(c.name, json.loads(c.arguments)) for c in calls] == [
        ("exec_command", {"cmd": "sed -n 1,40p api/handlers.go"})
    ]
    assert _assistant_text(response) == "Runtime toolset is degraded"


def test_envelope_tool_calls_win_over_native_ones() -> None:
    lines = _native_transcript(
        {
            "subtype": "success",
            "is_error": False,
            "structured_output": {
                "text": "",
                "tool_calls": [{"name": "finish_scan", "arguments": {}}],
            },
        },
        ("exec_command", {"cmd": "ls"}),
    )
    response = claude_bridge.decode_result(claude_bridge.parse_transcript(lines), _TOOLS)
    assert [c.name for c in _tool_calls(response)] == ["finish_scan"]


def test_unregistered_native_calls_are_not_salvaged() -> None:
    # A native Bash call is the model reaching for Claude Code's own tool; Strix
    # never registered it, so running it would be inventing a call.
    lines = _native_transcript(
        {
            "subtype": "success",
            "is_error": False,
            "structured_output": {"text": "hm", "tool_calls": []},
        },
        ("Bash", {"command": "ls"}),
    )
    response = claude_bridge.decode_result(claude_bridge.parse_transcript(lines), _TOOLS)
    assert _tool_calls(response) == []


def test_max_turns_salvages_native_calls() -> None:
    lines = _native_transcript(
        {"subtype": "error_max_turns", "is_error": True, "num_turns": 4},
        ("exec_command", {"cmd": "ls"}),
    )
    response = claude_bridge.decode_result(claude_bridge.parse_transcript(lines), _TOOLS)
    assert [c.name for c in _tool_calls(response)] == ["exec_command"]


def test_max_turns_without_salvage_raises_untagged() -> None:
    # Untagged, so the statusless retry starts a fresh process.
    lines = _native_transcript(
        {"subtype": "error_max_turns", "is_error": True, "num_turns": 4},
        ("Bash", {"command": "ls"}),
    )
    with pytest.raises(claude_bridge.ClaudeStreamError) as excinfo:
        claude_bridge.decode_result(claude_bridge.parse_transcript(lines), _TOOLS)
    assert excinfo.value.status_code is None


def test_structured_output_tool_use_is_not_a_native_call() -> None:
    lines = _native_transcript(
        {
            "subtype": "success",
            "is_error": False,
            "structured_output": {"text": "ok", "tool_calls": []},
        },
        ("StructuredOutput", {"text": "ok", "tool_calls": []}),
    )
    assert claude_bridge.NATIVE_CALLS_KEY not in claude_bridge.parse_transcript(lines)
