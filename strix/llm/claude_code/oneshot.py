"""Single-shot Claude Code model for Strix's auxiliary LLM calls (design §8.3).

``ClaudeCodeOneShotModel`` implements the openai-agents ``Model`` interface for the calls
that need a plain text answer and no tools: preflight, the dedupe judge, the
action-approval judge and the resume-fallback summariser. Each ``get_response`` spawns a
fresh ``claude -p`` (no tools, empty strict MCP config, one turn, no session persisted),
sends the rendered input as one user message and reads up to the ``result``.

Failures are mapped for the callers' existing retry logic (design §7):

* :class:`ClaudeCodeTransientError` (a ``ConnectionError``, so it counts as transient):
  429-less API errors, 5xx/529, crashes, EOF without a result;
* :class:`~strix.llm.claude_code.errors.ClaudeCodeRateLimitError`: 429 / rejected window;
* :class:`ClaudeCodeAuthError`: 401/403 or a "not logged in" result (never retried);
* :class:`ClaudeCodeRefusalError`: ``stop_reason == "refusal"``.
"""

# ruff: noqa: ARG002  (``Model`` interface arguments this one-shot model ignores)
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import tempfile
import uuid
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from agents.items import ModelResponse
from agents.models.interface import Model
from agents.usage import Usage
from openai.types.responses import ResponseOutputMessage, ResponseOutputText
from openai.types.responses.response_usage import InputTokensDetails, OutputTokensDetails

from strix.llm.claude_code.errors import (
    ClaudeCodeAuthError,
    ClaudeCodeError,
    ClaudeCodeProcessError,
    ClaudeCodeRateLimitError,
)
from strix.llm.claude_code.process import ClaudeCodeProcess
from strix.llm.claude_code.protocol import (
    AssistantMessage,
    RateLimitEvent,
    ResultMessage,
)


if TYPE_CHECKING:
    from agents.agent_output import AgentOutputSchemaBase
    from agents.handoffs import Handoff
    from agents.items import TResponseInputItem, TResponseStreamEvent
    from agents.model_settings import ModelSettings
    from agents.models.interface import ModelTracing
    from agents.tool import Tool
    from openai.types.responses.response_prompt_param import ResponsePromptParam


DEFAULT_TIMEOUT: Final = 300.0
_AUTH_STATUSES: Final = frozenset({401, 403})
_AUTH_TEXT: Final = re.compile(
    r"not logged in|please run /?(?:claude )?(?:auth )?login|invalid api key|"
    r"authentication[_ ](?:error|failed)|failed to authenticate|"
    r"oauth (?:token|session) (?:has )?expired|401",
    re.IGNORECASE,
)

ArgvBuilder = Callable[[str | None], Sequence[str]]
"""``(system_prompt_file | None) -> argv`` for callers that own the flags."""


class ClaudeCodeTransientError(ClaudeCodeError, ConnectionError):
    """A retryable failure (overload, 5xx, network, crash). Carries ``status_code``."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ClaudeCodeRefusalError(ClaudeCodeError):
    """The model refused the request (``stop_reason == "refusal"``)."""


def default_argv(
    binary: str,
    *,
    model: str,
    effort: str | None = None,
    system_prompt_file: str | None = None,
) -> list[str]:
    """The §8.3 command line, driven over stream-json so the protocol client is reused."""
    argv = [
        binary,
        "-p",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
        "--tools",
        "",
        "--max-turns",
        "1",
        "--no-session-persistence",
        "--setting-sources",
        "",
        "--strict-mcp-config",
        "--mcp-config",
        '{"mcpServers":{}}',
        "--disable-slash-commands",
        "--model",
        model,
    ]
    if effort:
        argv += ["--effort", effort]
    if system_prompt_file:
        argv += ["--system-prompt-file", system_prompt_file]
    return argv


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, Mapping):
                kind = part.get("type")
                if kind in ("input_text", "output_text", "text", "refusal"):
                    parts.append(str(part.get("text") or part.get("refusal") or ""))
                elif kind in ("input_image", "image"):
                    parts.append("[image omitted]")
                else:
                    parts.append(json.dumps(part, default=str))
        return "\n".join(p for p in parts if p)
    return "" if content is None else str(content)


def render_input(items: str | Sequence[Any]) -> str:
    """Render openai-agents input items as plain text.

    A lone user message is passed through verbatim; longer histories become
    ``[role]`` blocks, with tool calls and outputs rendered as text.
    """
    if isinstance(items, str):
        return items
    entries: list[tuple[str, str]] = []
    for item in items:
        if not isinstance(item, Mapping):
            entries.append(("user", str(item)))
            continue
        kind = item.get("type")
        if kind == "function_call":
            text = f"{item.get('name')}({item.get('arguments')})"
            entries.append(("assistant tool call", text))
        elif kind == "function_call_output":
            entries.append(("tool result", _content_text(item.get("output"))))
        elif kind in (None, "message"):
            entries.append((str(item.get("role") or "user"), _content_text(item.get("content"))))
        else:
            entries.append((str(kind), _content_text(item.get("content") or item.get("text"))))
    if len(entries) == 1 and entries[0][0] == "user":
        return entries[0][1]
    return "\n\n".join(f"[{role}]\n{text}" for role, text in entries)


def usage_from_result(result: ResultMessage) -> Usage:
    """Map the CLI's Anthropic-style usage onto the SDK ``Usage``."""

    def num(key: str) -> int:
        value = result.usage.get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) else 0

    cache_read = num("cache_read_input_tokens")
    input_tokens = num("input_tokens") + num("cache_creation_input_tokens") + cache_read
    output_tokens = num("output_tokens")
    return Usage(
        requests=1,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=input_tokens + output_tokens,
        input_tokens_details=InputTokensDetails(
            cached_tokens=cache_read, cache_write_tokens=num("cache_creation_input_tokens")
        ),
        output_tokens_details=OutputTokensDetails(reasoning_tokens=0),
    )


def classify_failure(
    result: ResultMessage, rate_limit: RateLimitEvent | None = None
) -> ClaudeCodeError | None:
    """Map a failed ``result`` to the error taxonomy of design §7; ``None`` if it is ok."""
    if result.stop_reason == "refusal":
        return ClaudeCodeRefusalError(result.result or "the model refused the request")
    if result.ok:
        return None
    status = result.api_error_status
    detail = (result.result or "; ".join(str(e) for e in result.errors) or result.subtype).strip()
    message = f"claude -p failed ({result.subtype}): {detail}"
    if status == 429 or (rate_limit is not None and rate_limit.info.rejected):
        info = rate_limit.info if rate_limit is not None else None
        return ClaudeCodeRateLimitError(
            message,
            resets_at=info.resets_at if info else None,
            window=info.rate_limit_type if info else None,
        )
    if status in _AUTH_STATUSES or (status is None and _AUTH_TEXT.search(detail)):
        return ClaudeCodeAuthError(
            f"{message}\nRun `claude auth login` and retry.", status_code=status
        )
    return ClaudeCodeTransientError(message, status_code=status)


class ClaudeCodeOneShotModel(Model):
    """``Model`` that answers each ``get_response`` with one tool-less ``claude -p`` turn."""

    def __init__(
        self,
        binary: str,
        model: str,
        *,
        effort: str | None = None,
        env: Mapping[str, str] | None = None,
        cwd: str | os.PathLike[str] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        argv_builder: ArgvBuilder | None = None,
    ) -> None:
        self.binary = binary
        self.model = model
        self.effort = effort
        self.env = dict(env) if env is not None else None
        self.cwd = cwd
        self.timeout = timeout
        self._argv_builder = argv_builder
        self.last_cost_usd: float | None = None

    @classmethod
    def from_settings(
        cls,
        settings: Any,
        model_name: str,
        effort: str | None = None,
        **kwargs: Any,
    ) -> ClaudeCodeOneShotModel:
        """Build from ``strix.config.claude_code`` helpers (imported lazily)."""
        from strix.config import claude_code as cfg  # noqa: PLC0415

        model = cfg.cli_model(model_name)
        if not model:
            raise ValueError(f"not a claude-code/<model> name: {model_name!r}")
        return cls(
            str(cfg.resolve_binary(settings.claude_code)),
            model,
            effort=cfg.effort_for(effort),
            env=cfg.worker_env(settings),
            **kwargs,
        )

    def _argv(self, prompt_file: str | None) -> list[str]:
        if self._argv_builder is not None:
            return list(self._argv_builder(prompt_file))
        return default_argv(
            self.binary, model=self.model, effort=self.effort, system_prompt_file=prompt_file
        )

    async def get_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        model_settings: ModelSettings,
        tools: list[Tool],
        output_schema: AgentOutputSchemaBase | None,
        handoffs: list[Handoff],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None = None,
        conversation_id: str | None = None,
        prompt: ResponsePromptParam | None = None,
    ) -> ModelResponse:
        if tools or handoffs or output_schema is not None:
            raise ValueError("ClaudeCodeOneShotModel does not support tools or output schemas")
        text_in = render_input(input)
        prompt_path: str | None = None
        try:
            if system_instructions:
                fd, prompt_path = tempfile.mkstemp(prefix="strix-cc-sys-", suffix=".md")
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(system_instructions)
            result = await asyncio.wait_for(self._run(text_in, prompt_path), self.timeout)
        except TimeoutError as exc:
            raise ClaudeCodeTransientError(
                f"claude -p did not answer within {self.timeout:g}s"
            ) from exc
        finally:
            if prompt_path:
                with contextlib.suppress(OSError):
                    Path(prompt_path).unlink()
        return self._to_response(result[0], result[1])

    async def _run(self, text: str, prompt_path: str | None) -> tuple[ResultMessage, str]:
        proc = ClaudeCodeProcess(self._argv(prompt_path), env=self.env, cwd=self.cwd)
        rate_limit: RateLimitEvent | None = None
        assistant_text: list[str] = []
        try:
            await proc.start()
            await proc.send_user(text)
            async for message in proc.receive_turn():
                if isinstance(message, RateLimitEvent):
                    rate_limit = message
                elif isinstance(message, AssistantMessage):
                    assistant_text.append(message.text)
                elif isinstance(message, ResultMessage):
                    error = classify_failure(message, rate_limit)
                    if error is not None:
                        raise error
                    self.last_cost_usd = message.total_cost_usd
                    return message, "".join(assistant_text)
        except ClaudeCodeProcessError as exc:
            raise ClaudeCodeTransientError(str(exc)) from exc
        finally:
            await proc.close()
        raise ClaudeCodeTransientError("claude -p ended without a result")  # pragma: no cover

    def _to_response(self, result: ResultMessage, assistant_text: str) -> ModelResponse:
        text = result.result if result.result else assistant_text
        message_id = f"msg_cc_{uuid.uuid4().hex[:24]}"
        output = ResponseOutputMessage(
            id=message_id,
            type="message",
            role="assistant",
            status="completed",
            content=[ResponseOutputText(type="output_text", text=text, annotations=[])],
        )
        return ModelResponse(
            output=[output],
            usage=usage_from_result(result),
            response_id=result.session_id or message_id,
        )

    async def stream_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        model_settings: ModelSettings,
        tools: list[Tool],
        output_schema: AgentOutputSchemaBase | None,
        handoffs: list[Handoff],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None = None,
        conversation_id: str | None = None,
        prompt: ResponsePromptParam | None = None,
    ) -> AsyncIterator[TResponseStreamEvent]:
        """Run the call to completion, then yield one ``response.completed`` event
        (the same contract as ``_NonStreamingModel``)."""
        from strix.config.models import _completed_stream_event  # noqa: PLC0415

        response = await self.get_response(
            system_instructions,
            input,
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            previous_response_id=previous_response_id,
            conversation_id=conversation_id,
            prompt=prompt,
        )
        yield _completed_stream_event(response, self.model)

    async def close(self) -> None:
        return None


__all__ = [
    "ClaudeCodeAuthError",
    "ClaudeCodeOneShotModel",
    "ClaudeCodeRefusalError",
    "ClaudeCodeTransientError",
    "classify_failure",
    "default_argv",
    "render_input",
    "usage_from_result",
]
