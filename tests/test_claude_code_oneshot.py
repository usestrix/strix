"""ClaudeCodeOneShotModel against the fake stream-json CLI."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from agents.items import ModelResponse
from agents.model_settings import ModelSettings
from agents.models.interface import ModelTracing

from strix.core.execution import _is_transient_model_error
from strix.llm.claude_code.errors import ClaudeCodeProtocolError, ClaudeCodeRateLimitError
from strix.llm.claude_code.oneshot import (
    ClaudeCodeAuthError,
    ClaudeCodeOneShotModel,
    ClaudeCodeRefusalError,
    ClaudeCodeTransientError,
    default_argv,
    render_input,
)


FAKE = Path(__file__).parent / "fixtures" / "fake_claude.py"


def _model(tmp_path: Path, steps: list[Any], **kwargs: Any) -> ClaudeCodeOneShotModel:
    env = dict(os.environ)
    env["FAKE_CLAUDE_SCENARIO"] = json.dumps({"steps": steps})
    env["FAKE_CLAUDE_RECORD"] = str(tmp_path / "record.json")
    kwargs.setdefault("timeout", 20)

    def argv(prompt_file: str | None) -> list[str]:
        base = default_argv("x", model="haiku", effort="low", system_prompt_file=prompt_file)
        (tmp_path / "argv.json").write_text(json.dumps(base))
        return [sys.executable, str(FAKE), *base[1:]]

    return ClaudeCodeOneShotModel(
        sys.executable, "haiku", env=env, cwd=tmp_path, argv_builder=argv, **kwargs
    )


async def _call(m: ClaudeCodeOneShotModel, text: Any = "hi", system: str | None = "sys") -> Any:
    return await m.get_response(
        system, text, ModelSettings(), [], None, [], ModelTracing.DISABLED,
        previous_response_id=None, conversation_id=None, prompt=None,
    )  # fmt: skip


def _text(resp: Any) -> Any:
    out: Any = resp.output[0]
    return out.content[0].text


def _ok(**result: Any) -> list[Any]:
    return [
        {"op": "expect", "type": "user"},
        {"op": "init"},
        {"op": "assistant", "content": [{"type": "text", "text": "pong"}]},
        {"op": "result", **result},
    ]


async def test_get_response_text_and_usage(tmp_path: Path) -> None:
    usage = {
        "input_tokens": 10,
        "cache_creation_input_tokens": 5,
        "cache_read_input_tokens": 100,
        "output_tokens": 7,
    }
    m = _model(tmp_path, _ok(result="pong", usage=usage, total_cost_usd=0.5))
    resp: Any = await _call(m)
    assert isinstance(resp, ModelResponse)
    assert _text(resp) == "pong"
    assert (resp.usage.input_tokens, resp.usage.output_tokens) == (115, 7)
    assert resp.usage.total_tokens == 122
    assert resp.usage.input_tokens_details.cached_tokens == 100
    assert resp.usage.requests == 1
    assert m.last_cost_usd == 0.5


async def test_empty_result_falls_back_to_assistant_text(tmp_path: Path) -> None:
    resp: Any = await _call(_model(tmp_path, _ok(result="")))
    assert _text(resp) == "pong"


async def test_user_text_reaches_cli_and_prompt_file_cleaned(tmp_path: Path) -> None:
    steps = _ok()
    steps[0] = {
        "op": "expect",
        "type": "user",
        "match": {"message": {"content": [{"type": "text", "text": "hello"}]}},
    }
    await _call(_model(tmp_path, steps), "hello")
    argv = json.loads((tmp_path / "argv.json").read_text())
    assert argv[argv.index("--tools") + 1] == ""
    assert argv[argv.index("--max-turns") + 1] == "1"
    assert "--no-session-persistence" in argv
    assert argv[argv.index("--mcp-config") + 1] == '{"mcpServers":{}}'
    assert not Path(argv[argv.index("--system-prompt-file") + 1]).exists()


async def test_no_system_prompt_omits_flag(tmp_path: Path) -> None:
    await _call(_model(tmp_path, _ok()), system=None)
    assert "--system-prompt-file" not in json.loads((tmp_path / "argv.json").read_text())


@pytest.mark.parametrize(
    ("result", "exc", "status"),
    [
        ({"is_error": True, "api_error_status": 529}, ClaudeCodeTransientError, 529),
        ({"is_error": True, "api_error_status": 503}, ClaudeCodeTransientError, 503),
        ({"is_error": True, "result": "boom"}, ClaudeCodeTransientError, None),
        ({"is_error": True, "subtype": "error_max_turns"}, ClaudeCodeTransientError, None),
        ({"is_error": True, "api_error_status": 401, "result": "bad"}, ClaudeCodeAuthError, 401),
        ({"is_error": True, "result": "Not logged in. Run /login"}, ClaudeCodeAuthError, None),
        (
            {
                "is_error": True,
                "result": "Failed to authenticate: OAuth session expired",
            },
            ClaudeCodeAuthError,
            None,
        ),
        ({"is_error": True, "api_error_status": 429}, ClaudeCodeRateLimitError, None),
        ({"stop_reason": "refusal", "result": "no"}, ClaudeCodeRefusalError, None),
    ],
)  # fmt: skip
async def test_error_mapping(
    tmp_path: Path, result: dict[str, Any], exc: type, status: Any
) -> None:
    with pytest.raises(exc) as info:
        await _call(_model(tmp_path, _ok(**result)))
    assert getattr(info.value, "status_code", None) == status


async def test_rejected_rate_limit_event_carries_reset(tmp_path: Path) -> None:
    steps = [
        {"op": "expect", "type": "user"},
        {"op": "init"},
        {
            "op": "emit",
            "message": {
                "type": "rate_limit_event",
                "rate_limit_info": {
                    "status": "rejected",
                    "rateLimitType": "five_hour",
                    "resetsAt": 1796143800,
                },
            },
        },
        {"op": "result", "is_error": True, "result": "limit"},
    ]
    with pytest.raises(ClaudeCodeRateLimitError) as info:
        await _call(_model(tmp_path, steps))
    assert info.value.resets_at == 1796143800
    assert info.value.window == "five_hour"


def test_transient_error_is_connection_error() -> None:
    assert _is_transient_model_error(ClaudeCodeTransientError("x", status_code=529))
    assert not _is_transient_model_error(ClaudeCodeAuthError("x"))
    assert not _is_transient_model_error(ClaudeCodeRefusalError("x"))


async def test_crash_without_result_is_transient(tmp_path: Path) -> None:
    steps = [{"op": "expect", "type": "user"}, {"op": "exit", "code": 1, "stderr": "kaput"}]
    with pytest.raises(ClaudeCodeTransientError, match="kaput"):
        await _call(_model(tmp_path, steps))


async def test_timeout_is_transient(tmp_path: Path) -> None:
    steps = [{"op": "expect", "type": "user"}, {"op": "hang"}]
    with pytest.raises(ClaudeCodeTransientError, match="did not answer"):
        await _call(_model(tmp_path, steps, timeout=1))


async def test_protocol_error_propagates(tmp_path: Path) -> None:
    steps = [{"op": "expect", "type": "user"}, {"op": "raw", "text": "not json"}]
    with pytest.raises(ClaudeCodeProtocolError):
        await _call(_model(tmp_path, steps))


async def test_rejects_tools(tmp_path: Path) -> None:
    m = _model(tmp_path, [])
    with pytest.raises(ValueError, match="tools"):
        await m.get_response(
            None, "x", ModelSettings(), [object()], None, [], ModelTracing.DISABLED,  # type: ignore[list-item]
            previous_response_id=None, conversation_id=None, prompt=None,
        )  # fmt: skip


async def test_stream_response_yields_single_completed_event(tmp_path: Path) -> None:
    m = _model(tmp_path, _ok(result="pong"))
    events = [
        e
        async for e in m.stream_response(
            "sys", "hi", ModelSettings(), [], None, [], ModelTracing.DISABLED,
            previous_response_id=None, conversation_id=None, prompt=None,
        )
    ]  # fmt: skip
    assert [e.type for e in events] == ["response.completed"]
    done: Any = getattr(events[0], "response")  # noqa: B009
    assert done.output[0].content[0].text == "pong"
    assert done.usage.output_tokens == 5


def test_render_input() -> None:
    assert render_input("plain") == "plain"
    assert render_input([{"role": "user", "content": "a"}]) == "a"
    out = render_input(
        [
            {"role": "user", "content": [{"type": "input_text", "text": "q"}]},
            {"type": "function_call", "name": "f", "arguments": "{}"},
            {"type": "function_call_output", "output": "r"},
        ]
    )
    assert "[user]\nq" in out
    assert "f({})" in out
    assert "[tool result]\nr" in out


def test_default_argv_effort_optional() -> None:
    assert "--effort" not in default_argv("c", model="m")
    argv = default_argv("c", model="m", effort="high")
    assert argv[argv.index("--effort") + 1] == "high"
