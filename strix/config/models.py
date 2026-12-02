"""SDK model configuration helpers."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import logging
import os
import time
import uuid
from collections.abc import AsyncGenerator
from typing import TYPE_CHECKING, Any, cast

from agents import (
    set_default_openai_api,
    set_default_openai_key,
    set_tracing_disabled,
)
from agents.model_settings import ModelSettings
from agents.models.fake_id import FAKE_RESPONSES_ID
from agents.models.interface import Model, ModelProvider
from agents.models.multi_provider import MultiProvider
from agents.models.openai_responses import OpenAIResponsesModel
from agents.retry import (
    ModelRetryBackoffSettings,
    ModelRetrySettings,
    RetryPolicyContext,
    retry_policies,
)
from openai.types.responses import (
    Response,
    ResponseCompletedEvent,
    ResponseOutputItemAddedEvent,
    ResponseOutputItemDoneEvent,
)
from openai.types.responses.response_usage import ResponseUsage
from openai.types.shared import Reasoning

from strix.agents.prompt import CACHE_POINT
from strix.config import claude_bridge, claude_code, claude_process, codex
from strix.config.loader import load_settings
from strix.config.tool_call_arguments import repair_input
from strix.config.tool_call_ids import TurnCallIdRewriter, dedupe_input
from strix.config.tool_call_limits import TurnToolCallLimiter
from strix.llm import request_log


if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from agents.agent_output import AgentOutputSchemaBase
    from agents.handoffs import Handoff
    from agents.items import ModelResponse, TResponseInputItem, TResponseStreamEvent
    from agents.models.interface import ModelTracing
    from agents.retry import ModelRetryAdvice, ModelRetryAdviceRequest
    from agents.tool import Tool
    from agents.usage import Usage
    from openai import AsyncOpenAI
    from openai.types.responses.response_prompt_param import ResponsePromptParam

    from strix.config.settings import ApiType, LlmSettings, ReasoningEffort, Settings


logger = logging.getLogger(__name__)


def request_timeout_extra_args(timeout_s: float | None) -> dict[str, float] | None:
    """Per-request model timeout; a plain float so ``ModelSettings.to_json_dict()`` stays serializable."""  # noqa: E501
    if not timeout_s or timeout_s <= 0:
        return None
    return {"timeout": timeout_s}


def _retry_statusless_provider_errors(context: RetryPolicyContext) -> bool:
    """Retry statusless provider errors (e.g. mid-stream quota/billing), but not aborts."""
    normalized = context.normalized
    if normalized.is_abort:
        return False
    if codex.is_content_guardrail_error(context.error):
        return False
    if claude_code.is_permanent_error(context.error):
        return False
    return normalized.status_code is None


class _CodexResponsesModel(OpenAIResponsesModel):
    """Responses model for the ChatGPT subscription backend (always streamed, stateless)."""

    def __init__(
        self,
        model: str,
        openai_client: AsyncOpenAI,
        *,
        reasoning_effort: ReasoningEffort | None = None,
    ) -> None:
        super().__init__(model, openai_client)
        self._reasoning_effort = reasoning_effort

    def _codex_settings(self, model_settings: ModelSettings) -> ModelSettings:
        overrides = ModelSettings(store=False, response_include=["reasoning.encrypted_content"])
        effort = self._reasoning_effort
        if effort and effort != "none":
            # Clamp to efforts the backend accepts.
            match effort:
                case "minimal":
                    effort = "low"
                case "xhigh" | "max":
                    effort = "high"
                case _:
                    pass
            overrides = overrides.resolve(ModelSettings(reasoning=Reasoning(effort=effort)))
        return model_settings.resolve(overrides)

    async def _fetch_response(self, *args: Any, stream: bool = False, **kwargs: Any) -> Any:
        if len(args) >= 3:  # model_settings is positional arg 2
            args = (*args[:2], self._codex_settings(args[2]), *args[3:])
        try:
            events = await super()._fetch_response(*args, stream=True, **kwargs)  # type: ignore[call-overload]
        except Exception as exc:
            guardrail = self._as_guardrail(exc)
            if guardrail is not None:
                raise guardrail from exc
            raise
        guarded = self._guarded(events)
        if stream:
            return guarded
        final_response = None
        async for event in guarded:
            if getattr(event, "type", None) == "response.completed":
                final_response = event.response
        if final_response is None:
            msg = "ChatGPT backend stream ended without a completed response"
            raise RuntimeError(msg)
        return final_response

    def _as_guardrail(self, exc: BaseException) -> codex.CodexContentGuardrailError | None:
        if isinstance(exc, codex.CodexContentGuardrailError):
            return exc
        if codex.is_content_guardrail_error(exc):
            return codex.CodexContentGuardrailError(self.model, exc)
        return None

    async def _guarded(self, events: Any) -> AsyncIterator[Any]:
        """Convert mid-stream guardrail rejections and close the stream on exit."""
        try:
            async for event in events:
                yield event
        except Exception as exc:
            guardrail = self._as_guardrail(exc)
            if guardrail is not None:
                raise guardrail from exc
            raise
        finally:
            await self._aclose(events)

    @staticmethod
    async def _aclose(events: Any) -> None:
        aclose = getattr(events, "aclose", None)
        if callable(aclose):
            with contextlib.suppress(Exception):
                await aclose()
            return
        close = getattr(events, "close", None)
        if callable(close):
            with contextlib.suppress(Exception):
                result = close()
                if inspect.isawaitable(result):
                    await result


class _NonStreamingModel(Model):
    """Serve the SDK's streamed run loop from a single non-streaming request.

    Some OpenAI-compatible gateways do not support Server-Sent Events, or
    deliver them unreliably (dropping structured tool-call deltas, or stalling
    mid-stream so the whole turn waits out the read timeout). The SDK run loop
    Strix uses only issues streamed requests, so such a gateway fails every
    turn. Opt in with ``LLM_DISABLE_STREAMING=true`` to wrap the resolved model
    so each turn makes one non-streaming ``get_response`` (``stream:false`` on
    the wire) and the completed result is replayed as a single terminal stream
    event. The run loop then executes tools and emits run items from that final
    response exactly as it would for a real stream, so nothing else changes.
    """

    def __init__(self, inner: Model) -> None:
        self._inner = inner

    async def close(self) -> None:
        await self._inner.close()

    def get_retry_advice(self, request: ModelRetryAdviceRequest) -> ModelRetryAdvice | None:
        return self._inner.get_retry_advice(request)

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
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> ModelResponse:
        return await self._inner.get_response(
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
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> AsyncIterator[TResponseStreamEvent]:
        response = await self._inner.get_response(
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
        yield _completed_stream_event(response, getattr(self._inner, "model", None))


def _request_timeout(model_settings: ModelSettings) -> float | None:
    """The caller's per-request timeout, as ``request_timeout_extra_args`` encodes it."""
    extra_args = model_settings.extra_args or {}
    timeout = extra_args.get("timeout")
    # bool is an int subclass, and a True here would silently become a 1s turn.
    if isinstance(timeout, bool) or not isinstance(timeout, int | float):
        return None
    return float(timeout)


def _record_claude_code_cost(result: dict[str, Any]) -> None:
    """Hand Claude Code's own per-turn cost to the run ledger.

    This backend never reaches LiteLLM, so ``litellm_cost_callback`` -- the hook
    every metered route relies on -- never fires for it. The ledger drops the
    value on a subscription run (``zero_cost``) and uses it in place of a local
    estimate on an API-key run, where the budget guard depends on it.
    """
    cost = claude_bridge.result_cost(result)
    if cost is None:
        return
    from strix.report.state import get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return
    try:
        report_state.record_observed_llm_cost(cost)
    except Exception:
        logger.exception("Failed to record observed Claude Code cost")


class _ClaudeCodeModel(Model):
    """Run a turn on a Claude Pro/Max subscription via the ``claude -p`` binary.

    Implements the Agents-SDK ``Model`` interface directly — there is no
    OpenAI-compatible endpoint here. Each turn shells out to Claude Code once
    (the model is stateless; Strix resends the full conversation each turn),
    forcing a single structured reply that ``claude_bridge`` folds into a
    ``ModelResponse``. Auth, token refresh, and the wire protocol are Claude
    Code's problem, not ours.

    A ``ClaudeStreamError`` carrying a 429/5xx ``status_code`` propagates
    unwrapped so the runner's retry policy classifies it exactly as it would an
    HTTP error from any other backend.
    """

    def __init__(self, slug: str, *, reasoning_effort: ReasoningEffort | None = None) -> None:
        self._slug = slug
        # Annotated: inferring the attribute from the assignment widens the
        # Literal alias to str, which reasoning_flags() then rejects.
        self._reasoning_effort: ReasoningEffort | None = reasoning_effort

    @property
    def model(self) -> str:
        return f"{claude_code.SUBSCRIPTION_PREFIX}{self._slug}"

    def _extra_args(self) -> list[str]:
        return claude_code.reasoning_flags(self._reasoning_effort)

    async def _run(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        tools: list[Tool],
        model_settings: ModelSettings,
    ) -> ModelResponse:
        # Most of ModelSettings is a Responses-API concern this transport has no
        # wire for, but two fields are real instructions from the rest of Strix
        # and are honoured: the request timeout (LLM_TIMEOUT) bounds the turn,
        # and parallel_tool_calls=False asks for one call per step.
        # Strip the LiteLLM `<cache_point>` marker so it never leaks into the
        # system prompt we send (this transport has no cache-point wire).
        if system_instructions:
            system_instructions = system_instructions.replace(CACHE_POINT, "")
        # Everything fixed for this agent (instructions, tool list, task) travels
        # via --system-prompt-file (run_turn), and the stdin user message carries
        # the history alone. Each request is then a prefix of the next one, so
        # the cache reads what was already sent instead of rewriting it.
        message = claude_bridge.build_message(input)
        system_prompt = claude_bridge.build_system_prompt(
            system_instructions,
            tools,
            parallel_tool_calls=model_settings.parallel_tool_calls is not False,
        )
        result = await claude_process.run_turn(
            self._slug,
            message,
            system_prompt=system_prompt,
            extra_args=self._extra_args(),
            structured=bool(tools),
            timeout=_request_timeout(model_settings),
        )
        # Record cost BEFORE decoding: decode_result raises on a --max-turns or
        # error-status result (ClaudeStreamError), but that turn still billed, and the
        # budget guard on an API-key run depends on seeing the spend. Recording first
        # keeps the ledger accurate even when the turn ends in an error we re-raise.
        _record_claude_code_cost(result)
        return claude_bridge.decode_result(
            result, tool_names=frozenset(tool.name for tool in tools)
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
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> ModelResponse:
        # The Model interface fixes this signature; the rest are Responses-API
        # concerns this transport has no wire for.
        del output_schema, handoffs, tracing
        del previous_response_id, conversation_id, prompt
        return await self._run(system_instructions, input, tools, model_settings)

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
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> AsyncIterator[TResponseStreamEvent]:
        del output_schema, handoffs, tracing
        del previous_response_id, conversation_id, prompt
        response = await self._run(system_instructions, input, tools, model_settings)
        yield _completed_stream_event(response, self.model)


class _TurnGuardModel(Model):
    """Keep one turn from corrupting the conversation or running away.

    Tool-call ids: providers that number calls per turn (``exec_command:0``,
    ...) restart the counter each turn, so the same id eventually appears twice
    in one conversation and strict providers reject every subsequent request.
    Ids that collide with the history are rewritten before the turn is
    recorded, and already-corrupted histories are repaired on the way out.

    Tool-call arguments: a turn whose ``arguments`` are not valid JSON fails
    that one call with a parse error, but the raw string is recorded and
    strict providers then reject every request that replays it. Such
    arguments are rewritten to a valid JSON object on the way out (see
    :mod:`strix.config.tool_call_arguments`).

    Tool-call volume: a degenerate response can queue hundreds of calls that
    the run loop then honours one by one. Only the first
    ``LLM_MAX_TOOL_CALLS_PER_TURN`` calls of a response are kept.

    Stalled streams: a turn that emits a few tokens and then goes silent is
    not covered by the request timeout, which resets on any byte (keepalives
    included). ``LLM_STREAM_IDLE_TIMEOUT`` bounds the gap between events so the
    turn fails instead of hanging, and the existing retry path replays it.
    ``LLM_STREAM_FIRST_EVENT_TIMEOUT`` and ``LLM_STREAM_TOTAL_TIMEOUT`` bound
    the first event and the whole stream.
    """

    def __init__(
        self,
        inner: Model,
        *,
        max_tool_calls_per_turn: int = 0,
        stream_idle_timeout: float | None = None,
        first_event_timeout: float | None = None,
        total_timeout: float | None = None,
    ) -> None:
        self._inner = inner
        self._max_tool_calls_per_turn = max_tool_calls_per_turn
        self._stream_idle_timeout = stream_idle_timeout
        self._first_event_timeout = first_event_timeout
        self._total_timeout = total_timeout

    def _limiter(self) -> TurnToolCallLimiter:
        return TurnToolCallLimiter(self._max_tool_calls_per_turn)

    def _log_dropped(self, limiter: TurnToolCallLimiter) -> None:
        if limiter.dropped:
            logger.warning(
                "dropped %d tool call(s) past the per-response limit of %d",
                limiter.dropped,
                self._max_tool_calls_per_turn,
            )

    async def close(self) -> None:
        await self._inner.close()

    def get_retry_advice(self, request: ModelRetryAdviceRequest) -> ModelRetryAdvice | None:
        return self._inner.get_retry_advice(request)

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
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> ModelResponse:
        sanitized = _sanitize_input(input)
        rewriter = TurnCallIdRewriter(sanitized)
        system_instructions, sanitized = _split_cached_prefix(
            system_instructions, sanitized, model_settings
        )
        response = await self._inner.get_response(
            system_instructions,
            cast("str | list[TResponseInputItem]", sanitized),
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            previous_response_id=previous_response_id,
            conversation_id=conversation_id,
            prompt=prompt,
        )
        limiter = self._limiter()
        response.output = limiter.filter_items(rewriter.rewrite_items(list(response.output)))
        self._log_dropped(limiter)
        return response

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
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> AsyncIterator[TResponseStreamEvent]:
        sanitized = _sanitize_input(input)
        rewriter = TurnCallIdRewriter(sanitized)
        system_instructions, sanitized = _split_cached_prefix(
            system_instructions, sanitized, model_settings
        )
        limiter = self._limiter()
        stream = self._inner.stream_response(
            system_instructions,
            cast("str | list[TResponseInputItem]", sanitized),
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            previous_response_id=previous_response_id,
            conversation_id=conversation_id,
            prompt=prompt,
        )
        async for event in _with_timeouts(
            stream,
            idle=self._stream_idle_timeout,
            first_event=self._first_event_timeout,
            total=self._total_timeout,
        ):
            guarded = _guard_event(event, rewriter, limiter)
            if guarded is not None:
                yield guarded
        self._log_dropped(limiter)


def _sanitize_input(model_input: str | list[TResponseInputItem]) -> str | list[Any]:
    return repair_input(dedupe_input(model_input))


def _split_cached_prefix(
    system_instructions: str | None,
    model_input: str | list[Any],
    model_settings: ModelSettings,
) -> tuple[str | None, str | list[Any]]:
    """Split the system prompt at each ``CACHE_POINT`` on cache-point routes.

    LiteLLM puts a cache point at the end of each system message, so each part
    gets its own. Other routes get the prompt with the markers removed.
    """
    if not system_instructions or CACHE_POINT not in system_instructions:
        return system_instructions, model_input
    extra_args = model_settings.extra_args or {}
    if "cache_control_injection_points" not in extra_args:
        return system_instructions.replace(CACHE_POINT, ""), model_input
    if isinstance(model_input, str):
        model_input = [{"role": "user", "content": model_input}]
    parts = [part for part in system_instructions.split(CACHE_POINT) if part.strip()]
    return None, [*({"role": "system", "content": part} for part in parts), *model_input]


async def _aclose(stream: AsyncIterator[TResponseStreamEvent]) -> None:
    if isinstance(stream, AsyncGenerator):
        with contextlib.suppress(Exception):
            await stream.aclose()


async def _with_timeouts(
    stream: AsyncIterator[TResponseStreamEvent],
    *,
    idle: float | None = None,
    first_event: float | None = None,
    total: float | None = None,
) -> AsyncIterator[TResponseStreamEvent]:
    """Bound the first event, the gap between events and the whole stream; None is no bound."""
    iterator = stream.__aiter__()
    started = time.monotonic()
    while True:
        limits: list[tuple[float, float, str]] = []
        # Wait until the soonest limit expires: first-event (else idle) until the
        # first event arrives, then idle; plus whatever is left of the total.
        if first_event is not None:
            limits.append((first_event, first_event, "stream_first_event_timeout"))
        elif idle is not None:
            limits.append((idle, idle, "stream_idle_timeout"))
        if total is not None:
            left = max(0.0, started + total - time.monotonic())
            limits.append((left, total, "stream_total_timeout"))
        try:
            if limits:
                event = await _next_event(iterator, *min(limits))
            else:
                event = await iterator.__anext__()
        except StopAsyncIteration:
            return
        except TimeoutError as exc:
            await _aclose(stream)
            logger.warning("%s; abandoning the turn", exc)
            raise
        first_event = None
        yield event


async def _next_event(
    iterator: AsyncIterator[TResponseStreamEvent], wait: float, limit: float, reason: str
) -> TResponseStreamEvent:
    # asyncio.timeout() cancels without a message, so the request log could not
    # tell this from a shutdown; this is asyncio.timeout() with a message.
    task = asyncio.current_task()
    assert task is not None
    cancelling = task.cancelling()
    expired = False

    def expire() -> None:
        nonlocal expired
        expired = True
        task.cancel(msg=f"{request_log.CANCEL_REASON_PREFIX}{reason}")

    handle = asyncio.get_running_loop().call_later(wait, expire)
    try:
        return await iterator.__anext__()
    except BaseException as exc:
        if expired and task.uncancel() <= cancelling and isinstance(exc, asyncio.CancelledError):
            raise TimeoutError(f"model stream hit {reason} ({limit:.0f}s)") from None
        raise
    finally:
        handle.cancel()


def _guard_event(
    event: TResponseStreamEvent, rewriter: TurnCallIdRewriter, limiter: TurnToolCallLimiter
) -> TResponseStreamEvent | None:
    if isinstance(event, ResponseOutputItemAddedEvent | ResponseOutputItemDoneEvent):
        rewritten = rewriter.rewrite_item(event.item, event.output_index)
        if not limiter.allow(rewritten):
            return None
        if rewritten is not event.item:
            return event.model_copy(update={"item": rewritten})
        return event
    if isinstance(event, ResponseCompletedEvent):
        original = list(event.response.output)
        output = limiter.filter_items(rewriter.rewrite_items(original))
        if output != original:
            return event.model_copy(
                update={"response": event.response.model_copy(update={"output": output})}
            )
    return event


def _completed_stream_event(
    model_response: ModelResponse, model_name: object | None
) -> TResponseStreamEvent:
    """Wrap a non-streamed ``ModelResponse`` as the terminal event of a stream.

    The run loop builds its authoritative per-turn response solely from the
    ``response.completed`` event, so a single event carrying the full output
    and usage is all it needs.
    """
    response = Response(
        id=model_response.response_id or FAKE_RESPONSES_ID,
        created_at=time.time(),
        model=str(model_name) if model_name else "",
        object="response",
        output=list(model_response.output),
        tool_choice="auto",
        tools=[],
        parallel_tool_calls=False,
        usage=_response_usage(model_response.usage),
    )
    return ResponseCompletedEvent(
        response=response,
        sequence_number=0,
        type="response.completed",
    )


def _response_usage(usage: Usage | None) -> ResponseUsage | None:
    if usage is None:
        return None
    return ResponseUsage(
        input_tokens=usage.input_tokens,
        output_tokens=usage.output_tokens,
        total_tokens=usage.total_tokens,
        input_tokens_details=usage.input_tokens_details,
        output_tokens_details=usage.output_tokens_details,
    )


class _CredentialedLitellmProvider(ModelProvider):
    """LiteLLM route bound to one endpoint's credentials.

    ``LitellmProvider`` reads them from the process-wide LiteLLM globals, which
    belong to the main model; a secondary endpoint needs its own.
    """

    def __init__(self, api_key: str | None, base_url: str | None) -> None:
        self._api_key = api_key
        self._base_url = base_url

    def get_model(self, model_name: str | None) -> Model:
        from agents.extensions.models.litellm_model import LitellmModel
        from agents.models.default_models import get_default_model

        return LitellmModel(
            model=model_name or get_default_model(),
            api_key=self._api_key,
            base_url=self._base_url,
        )


class StrixProvider(MultiProvider):
    """Route any non-OpenAI prefix through LiteLLM with the prefix preserved,
    so users type ``deepseek/deepseek-chat`` rather than
    ``litellm/deepseek/deepseek-chat``.

    ``api_key``/``base_url`` bind every route this provider resolves to one
    endpoint, for a secondary model (the dedupe judge) whose endpoint differs
    from the main model's process-wide defaults.
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            openai_api_key=api_key,
            openai_base_url=base_url,
            # A custom endpoint is OpenAI-compatible, i.e. chat completions; the
            # global default is the main model's and may say otherwise.
            openai_use_responses=False if base_url else None,
            **kwargs,
        )
        self._override_api_key = api_key
        self._override_base_url = base_url

    def _create_fallback_provider(self, prefix: str) -> ModelProvider:
        if prefix == "litellm" and (self._override_api_key or self._override_base_url):
            return _CredentialedLitellmProvider(self._override_api_key, self._override_base_url)
        return super()._create_fallback_provider(prefix)

    def _resolve_prefixed_model(
        self,
        *,
        original_model_name: str,
        prefix: str,
        stripped_model_name: str | None,
    ) -> tuple[ModelProvider, str | None]:
        if prefix in {"openai", "litellm", "any-llm"}:
            return super()._resolve_prefixed_model(
                original_model_name=original_model_name,
                prefix=prefix,
                stripped_model_name=stripped_model_name,
            )
        if prefix == "ollama" and stripped_model_name:
            return self._get_fallback_provider("litellm"), f"ollama_chat/{stripped_model_name}"
        return self._get_fallback_provider("litellm"), original_model_name

    def get_model(self, model_name: str | None) -> Model:
        llm = load_settings().llm
        cc_slug = claude_code.claude_code_model(model_name)
        slug = codex.subscription_model(model_name)
        # The settings use 0 for no bound.
        idle_timeout = float(llm.stream_idle_timeout) or None
        first_event_timeout = float(llm.stream_first_event_timeout) or None
        total_timeout = float(llm.stream_total_timeout) or None
        if cc_slug:
            # The Claude Code backend emits its single event only after the
            # subprocess turn completes, so idle-gap and first-event bounds are
            # meaningless and LLM_DISABLE_STREAMING does not apply — same stance
            # as codex / the non-streaming wrapper below.
            # Wrap in RequestLoggingModel like the codex branch: this backend never
            # reaches LiteLLM, so without the wrapper a Claude turn leaves no row in
            # run.json's llm_requests when telemetry.run_record_timings is on. There is
            # no HTTP client here (it shells out), so the httpx HttpReply stays empty
            # and status/headers degrade gracefully; timing, tokens, provider, model and
            # agent are still captured, and an error turn (max-turns / 429) still emits.
            model: Model = request_log.RequestLoggingModel(
                _ClaudeCodeModel(cc_slug, reasoning_effort=llm.reasoning_effort),
                model_name=cc_slug,
                provider=claude_code.PROVIDER,
                base_url=None,
            )
            # No stream bounds: a single event arrives only at completion, so an
            # idle/first-event/total limit would abandon every turn. None = no bound
            # (0.0 is a real 0s limit here, not "unbounded").
            idle_timeout = first_event_timeout = total_timeout = None
        elif slug:
            # The ChatGPT subscription backend is always streamed; it has no
            # non-streaming mode to fall back to, so LLM_DISABLE_STREAMING
            # does not apply here.
            model = request_log.RequestLoggingModel(
                _CodexResponsesModel(
                    slug,
                    codex.get_subscription_client(),
                    reasoning_effort=llm.reasoning_effort,
                ),
                model_name=slug,
                provider="openai-codex",
                base_url=None,
            )
        else:
            model = super().get_model(model_name)
            resolved_name = model_name or llm.model or "unknown"
            if _routes_via_litellm(model):
                # LiteLLM's callbacks log every reply; only a cancelled attempt
                # (stream idle timeout, abandoned turn) escapes them.
                model = request_log.RequestLoggingModel(
                    model,
                    model_name=resolved_name,
                    provider=_litellm_provider(resolved_name),
                    base_url=self._override_base_url or llm.api_base,
                    route="litellm",
                    abandoned_only=True,
                )
            else:
                model = request_log.RequestLoggingModel(
                    model,
                    model_name=resolved_name,
                    provider="openai",
                    base_url=self._override_base_url or llm.api_base,
                )
            if llm.disable_streaming:
                model = _NonStreamingModel(model)
                # The wrapper emits its single event only once the whole request
                # is done, so an idle gap is meaningless here; the request
                # timeout bounds it instead.
                idle_timeout = first_event_timeout = total_timeout = None
        return _TurnGuardModel(
            model,
            max_tool_calls_per_turn=llm.max_tool_calls_per_turn,
            stream_idle_timeout=idle_timeout,
            first_event_timeout=first_event_timeout,
            total_timeout=total_timeout,
        )


def _routes_via_litellm(model: Model) -> bool:
    """LiteLLM-backed models are captured by the LiteLLM callback, not the wrapper."""
    from agents.extensions.models.litellm_model import LitellmModel

    return isinstance(model, LitellmModel)


def _litellm_provider(model_name: str) -> str | None:
    """The provider LiteLLM will route ``model_name`` to, if it can tell."""
    try:
        import litellm

        return str(litellm.get_llm_provider(model_name)[1])
    except Exception:  # noqa: BLE001 - unknown model ids are the provider's problem, not the log's
        return None


DEFAULT_MODEL_RETRY = ModelRetrySettings(
    max_retries=5,
    backoff=ModelRetryBackoffSettings(
        initial_delay=2.0,
        max_delay=90.0,
        multiplier=2.0,
        jitter=False,
    ),
    policy=retry_policies.any(
        retry_policies.provider_suggested(),
        retry_policies.network_error(),
        # 529 is Anthropic's "Overloaded". LiteLLM-backed routes never surface it
        # bare (its exception mapper folds 529 into a 500 InternalServerError), so
        # this tuple never needed it; the Claude Code backend bypasses LiteLLM and
        # reports the status the CLI gives it, making it the first route that can.
        retry_policies.http_status((429, 500, 502, 503, 504, 529)),
        _retry_statusless_provider_errors,
    ),
)


def configure_sdk_model_defaults(settings: Settings) -> None:
    """Apply Strix config to SDK-native defaults."""
    llm = settings.llm
    set_tracing_disabled(True)
    from strix.report.state import record_llm_request

    request_log.install()
    if settings.telemetry.run_record_timings:
        request_log.register_sink(record_llm_request)
    if codex.subscription_model(llm.model) or claude_code.claude_code_model(llm.model):
        # Neither subscription backend routes through LiteLLM, but stray metadata
        # lookups (token counting, model info) still hit it with an unmapped name
        # and would print LiteLLM's "Provider List" banner. Silence it here since
        # the usual _configure_litellm_compatibility() path is skipped.
        import litellm

        litellm.suppress_debug_info = True
        return
    _configure_litellm_compatibility()
    _configure_openrouter_attribution(llm.model)
    if llm.api_key:
        set_default_openai_key(llm.api_key, use_for_tracing=False)
        _configure_litellm_default("api_key", llm.api_key)
        _mirror_api_key_to_provider_env(llm.model, llm.api_key)
    if llm.api_base:
        os.environ["OPENAI_BASE_URL"] = llm.api_base
        _configure_litellm_default("api_base", llm.api_base)
    configure_sdk_api_route(llm.model or "", settings)
    _configure_extra_headers(llm)


def configure_sdk_api_route(model_name: str, settings: Settings) -> None:
    """Point SDK-native OpenAI requests for ``model_name`` at Responses or chat completions."""
    api_type = resolve_api_type(model_name, settings)
    logger.info("OpenAI API route for %s: %s", model_name, api_type)
    set_default_openai_api(api_type)


_RESPONSES_ENDPOINT = "/v1/responses"


def resolve_api_type(model_name: str, settings: Settings) -> ApiType:
    """The SDK-native OpenAI route for ``model_name``: Responses or chat completions.

    An explicit ``STRIX_API_TYPE`` wins. Otherwise the model decides: Responses
    when LiteLLM's catalog lists ``/v1/responses`` for it, chat completions for
    everything else.
    """
    if settings.llm.api_type is not None:
        return settings.llm.api_type
    if _RESPONSES_ENDPOINT in _catalog_supported_endpoints(model_name):
        return "responses"
    return "chat_completions"


def _catalog_supported_endpoints(model_name: str) -> list[str]:
    entry = _catalog_entry(model_name)
    endpoints = entry.get("supported_endpoints") if entry else None
    return [str(e) for e in endpoints] if isinstance(endpoints, list) else []


def _mirror_api_key_to_provider_env(model_name: str | None, api_key: str) -> None:
    if not model_name:
        return
    import litellm

    name = model_name.strip()
    for prefix in ("litellm/", "any-llm/"):
        if name.lower().startswith(prefix):
            name = name[len(prefix) :]
            break
    try:
        report = litellm.validate_environment(model=name.lower())
    except Exception:  # noqa: BLE001
        return
    for env_key in report.get("missing_keys") or []:
        if env_key.endswith("_API_KEY"):
            os.environ.setdefault(env_key, api_key)


def _configure_litellm_compatibility() -> None:
    """Apply LiteLLM compatibility, privacy, and callback settings."""
    import litellm

    litellm.drop_params = True
    litellm.modify_params = True
    litellm.turn_off_message_logging = True
    # Strix uses LiteLLM's success callback to capture provider-reported cost.
    # Disabling streaming logging also disables that callback for streamed calls.
    litellm.disable_streaming_logging = False
    litellm.suppress_debug_info = True

    _register_litellm_cost_callback()
    _install_openrouter_stream_cost_capture()


# Agent ids are 8 hex characters and can repeat across runs; the session id
# OpenRouter pins a provider to must not, so each agent gets its own UUID.
_OPENROUTER_SESSION_IDS: dict[str, str] = {}


def _install_openrouter_stream_cost_capture() -> None:
    """Preserve OpenRouter's per-stream cost, which LiteLLM drops when streaming.

    OpenRouter reports the real charge in ``usage.cost`` of the final stream
    chunk, but LiteLLM rebuilds streamed responses from token-only fields and
    discards it (its non-streamed path stashes the cost in hidden params; the
    streaming path does not). Every scan streams, so without this the cost is
    lost and Strix falls back to a cost-map estimate that is missing entirely
    for new models (e.g. kimi-k3), reporting $0. Subclass the OpenRouter
    streaming handler to record the cost keyed by response id so the cost
    callback can recover the exact charge for the matching rebuilt response.
    """
    import litellm
    from litellm.llms.openrouter.chat.transformation import (
        OpenRouterChatCompletionStreamingHandler,
        OpenrouterConfig,
    )

    from strix.report.state import record_openrouter_provider, streamed_openrouter_costs

    class _StrixOpenRouterStreamingHandler(OpenRouterChatCompletionStreamingHandler):
        def chunk_parser(self, chunk: dict[str, Any]) -> Any:
            # Before parsing: LiteLLM raises on an error chunk and drops its
            # top-level ``provider``.
            request_log.record_upstream_provider(
                chunk.get("provider"), _openrouter_error_type(chunk.get("error"))
            )
            stream = super().chunk_parser(chunk)
            usage = chunk.get("usage")
            response_id = chunk.get("id") or getattr(stream, "id", None)
            streamed_openrouter_costs.remember(response_id, usage)
            if usage:
                record_openrouter_provider(chunk.get("provider"), usage)
            return stream

    class _StrixOpenrouterConfig(OpenrouterConfig):
        def get_model_response_iterator(
            self, streaming_response: Any, sync_stream: bool, json_mode: bool | None = False
        ) -> Any:
            return _StrixOpenRouterStreamingHandler(
                streaming_response=streaming_response,
                sync_stream=sync_stream,
                json_mode=json_mode,
            )

        def get_error_class(self, error_message: str, status_code: int, headers: Any) -> Any:
            # A non-2xx reply names the provider in ``error.metadata``.
            with contextlib.suppress(Exception):
                error = json.loads(error_message)["error"]
                request_log.record_upstream_provider(
                    error["metadata"].get("provider_name"), _openrouter_error_type(error)
                )
            return super().get_error_class(error_message, status_code, headers)

        def transform_response(self, *args: Any, **kwargs: Any) -> Any:
            # Non-streamed replies (LLM_DISABLE_STREAMING) skip the chunk parser.
            response = super().transform_response(*args, **kwargs)
            raw_response = kwargs.get("raw_response", args[1] if len(args) > 1 else None)
            with contextlib.suppress(Exception):
                body = raw_response.json()  # type: ignore[union-attr]
                request_log.record_upstream_provider(body.get("provider"))
                if body.get("usage"):
                    record_openrouter_provider(body.get("provider"), body["usage"])
            return response

        def transform_request(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            # Pin each agent's calls to one upstream provider so its prompt cache
            # survives between turns.
            body = super().transform_request(*args, **kwargs)
            agent_id = request_log.current_call_context().agent_id
            if agent_id and load_settings().llm.openrouter_sticky_sessions:
                session_id = _OPENROUTER_SESSION_IDS.setdefault(agent_id, str(uuid.uuid4()))
                body.setdefault("session_id", session_id)
            return body

    # LiteLLM's provider-config factory reads litellm.OpenrouterConfig at call
    # time, so overriding the attribute is enough for the subclass to take
    # effect. (type: ignore — mypy rejects reassigning a class attribute.)
    litellm.OpenrouterConfig = _StrixOpenrouterConfig  # type: ignore[misc]


def _openrouter_error_type(error: object) -> object:
    if isinstance(error, dict):
        metadata = error.get("metadata")
        if isinstance(metadata, dict):
            return metadata.get("error_type")
    return None


OPENROUTER_ATTRIBUTION_HEADERS = {
    "HTTP-Referer": "https://strix.ai",
    "X-Title": "Strix",
    "X-OpenRouter-Categories": "cli-agent",
}


def is_openrouter_model(model_name: str | None) -> bool:
    return bool(model_name) and "openrouter/" in (model_name or "").strip().lower()


def _configure_openrouter_attribution(model_name: str | None) -> None:
    import litellm

    current: object = litellm.headers
    existing: dict[str, str] = current if isinstance(current, dict) else {}
    if not is_openrouter_model(model_name):
        if any(key in existing for key in OPENROUTER_ATTRIBUTION_HEADERS):
            remaining = {
                k: v for k, v in existing.items() if k not in OPENROUTER_ATTRIBUTION_HEADERS
            }
            litellm.headers = remaining or None  # type: ignore[assignment]
        return

    litellm.headers = {**existing, **OPENROUTER_ATTRIBUTION_HEADERS}  # type: ignore[assignment]


def _configure_extra_headers(llm: LlmSettings) -> None:
    """Send user-provided default headers on every LLM request.

    Some OpenAI-compatible endpoints require extra HTTP headers (e.g. request
    attribution or tenant routing) alongside the bearer token. Users supply
    them via ``LLM_EXTRA_HEADERS``; they are applied to both routing paths:
    the LiteLLM route (``litellm.headers``) and the SDK-native OpenAI route
    (a default client carrying ``default_headers``), so they take effect
    regardless of the ``STRIX_LLM`` prefix.
    """
    headers = llm.extra_headers
    if not headers:
        return
    _merge_litellm_headers(headers)
    _register_openai_client_with_headers(llm, headers)


def _merge_litellm_headers(headers: dict[str, str]) -> None:
    import litellm

    current: object = litellm.headers
    existing: dict[str, str] = current if isinstance(current, dict) else {}
    litellm.headers = {**existing, **headers}  # type: ignore[assignment]


def _register_openai_client_with_headers(llm: LlmSettings, headers: dict[str, str]) -> None:
    from agents import set_default_openai_client
    from agents.models.openai_provider import shared_http_client
    from openai import AsyncOpenAI

    client = AsyncOpenAI(
        api_key=llm.api_key or "not-needed",
        base_url=llm.api_base,
        default_headers=dict(headers),
        # The SDK's shared client is the one the request log observes for
        # reply status, headers and provider request ids.
        http_client=shared_http_client(),
    )
    set_default_openai_client(client, use_for_tracing=False)


def _register_litellm_cost_callback() -> None:
    import litellm

    from strix.report.state import litellm_cost_callback

    for bucket_name in ("success_callback", "_async_success_callback"):
        bucket = getattr(litellm, bucket_name, None)
        if not isinstance(bucket, list):
            continue
        if litellm_cost_callback in bucket:
            continue
        bucket.append(litellm_cost_callback)


def _configure_litellm_default(name: str, value: str) -> None:
    """Set LiteLLM's module-level defaults without adding a provider wrapper."""
    import litellm

    setattr(litellm, name, value)


def uses_chat_completions_tool_schema(model_name: str, settings: Settings) -> bool:
    """Return whether the resolved SDK route can only receive JSON function tools."""
    # The ChatGPT backend speaks the native Responses API, which handles special
    # tool types (apply_patch) itself. The Claude Code bridge does NOT — it
    # renders tools as JSON function schemas and reads back {name, arguments},
    # so those special tools must be converted to plain function tools (True).
    if codex.subscription_model(model_name):
        return False
    if claude_code.claude_code_model(model_name):
        return True
    model = model_name.strip().lower()
    if "/" in model and not model.startswith("openai/"):
        return True
    return resolve_api_type(model_name, settings) == "chat_completions"


def supports_strict_tool_schemas(model_name: str) -> bool:
    """Return whether the route accepts strict tool schemas for Strix's toolset.

    Claude caps a request at 20 strict tools and 16 union-typed parameters
    across all strict schemas. Strix ships ~30 tools and the strict dialect
    turns every optional parameter into a nullable union, so both caps are
    exceeded and the request is rejected outright.
    """
    name = model_name.strip().lower()
    return not any(marker in name for marker in _ANTHROPIC_MODEL_MARKERS)


def model_supports_reasoning(model_name: str) -> bool:
    entry = _catalog_entry(model_name)
    return bool(entry and entry.get("supports_reasoning"))


def model_supports_images(model_name: str) -> bool:
    """Return whether the model accepts image input. Assume yes until proven otherwise."""
    entry = _catalog_entry(model_name)
    return entry is None or bool(entry.get("supports_vision"))


def _bare_openai_name(model_name: str) -> str:
    name = model_name.strip().lower()
    for prefix in ("litellm/", "any-llm/", "openai/"):
        if name.startswith(prefix):
            return name[len(prefix) :]
    return name


def _catalog_entry(model_name: str) -> dict[str, Any] | None:
    """LiteLLM's cost-map entry for the model, looked up as it would route it."""
    import litellm

    name = _bare_openai_name(model_name)
    entry = litellm.model_cost.get(name)
    if entry is None and "/" in name:
        entry = litellm.model_cost.get(name.rsplit("/", 1)[1])
    return entry if isinstance(entry, dict) else None


def is_known_openai_bare_model(model_name: str) -> bool:
    import litellm

    name = model_name.strip().lower()
    if not name or "/" in name:
        return False
    entry = litellm.model_cost.get(name)
    return bool(entry and entry.get("litellm_provider") == "openai")


_ANTHROPIC_MODEL_MARKERS = ("anthropic", "claude", "sonnet", "opus", "haiku")


def is_claude_model(model_name: str) -> bool:
    return "claude" in (model_name or "").strip().lower()


def routes_through_litellm(model_name: str | None) -> bool:
    """Whether :class:`StrixProvider` sends this model through LiteLLM.

    Bare names and the ``openai/``/``any-llm/`` prefixes are served by the SDK's
    own clients, which raise ``TypeError`` on request fields they do not know,
    so LiteLLM-only fields must not be attached there. A bare ``claude-...``
    name is exactly that case: an ``LLM_API_BASE`` pointing at an
    OpenAI-compatible gateway in front of Claude.

    Both subscription backends are served by their own transport, never by
    LiteLLM: ``chatgpt/`` by the Responses client and ``claude-code/`` by the
    ``claude -p`` bridge.
    """
    name = (model_name or "").strip()
    if not name or codex.subscription_model(name) or claude_code.claude_code_model(name):
        return False
    prefix, _, rest = name.partition("/")
    return bool(rest) and prefix.lower() not in {"openai", "any-llm"}


def is_bedrock_route(model_name: str) -> bool:
    name = (model_name or "").strip().lower()
    return name.startswith("bedrock/") or "anthropic." in name


def _prompt_cache_name_candidates(model_name: str) -> list[str]:
    # LiteLLM's model map keys the same model under several names; strip the
    # route prefix, then leading dotted segments (region, provider).
    name = (model_name or "").strip().lower()
    for prefix in ("litellm/", "bedrock/"):
        if name.startswith(prefix):
            name = name[len(prefix) :]
            break
    candidates = [name]
    rest = name
    while "." in rest:
        rest = rest.split(".", 1)[1]
        candidates.append(rest)
    return candidates


def bedrock_route_supports_prompt_caching(model_name: str) -> bool:
    # Bedrock rejects the cache marker for models LiteLLM's map doesn't
    # recognise as cache-capable, so callers withhold it unless confirmed here.
    import litellm

    checker = getattr(getattr(litellm, "utils", None), "supports_prompt_caching", None)
    for cand in _prompt_cache_name_candidates(model_name):
        if checker is not None:
            with contextlib.suppress(Exception):
                if checker(cand):
                    return True
        entry = litellm.model_cost.get(cand)
        if entry and entry.get("supports_prompt_caching"):
            return True
    return False
