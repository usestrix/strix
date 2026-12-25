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
from collections.abc import AsyncGenerator, Sequence
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlparse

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
from agents.models.reasoning_content_replay import default_should_replay_reasoning_content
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
from strix.config import codex
from strix.config.loader import load_settings
from strix.config.tool_call_arguments import repair_input
from strix.config.tool_call_ids import TurnCallIdRewriter, dedupe_input
from strix.config.tool_call_limits import TurnToolCallLimiter
from strix.llm import request_log
from strix.llm.provider_errors import ProviderFailure, classify_provider_failure


if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from agents.agent_output import AgentOutputSchemaBase
    from agents.handoffs import Handoff
    from agents.items import ModelResponse, TResponseInputItem, TResponseStreamEvent
    from agents.models.interface import ModelTracing
    from agents.models.reasoning_content_replay import ReasoningContentReplayContext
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


def provider_quota_pause(error: BaseException) -> ProviderFailure | None:
    """Why ``error`` should pause the scan, or None. Off unless the user opted in."""
    if not load_settings().llm.pause_on_provider_quota:
        return None
    return classify_provider_failure(error)


def _unless_out_of_quota(policy: Any) -> Any:
    """Skip retries for an exhausted provider account when the scan pauses on those."""

    def decide(context: RetryPolicyContext) -> Any:
        if provider_quota_pause(context.error) is not None:
            return False
        return policy(context)

    return decide


def _retry_statusless_provider_errors(context: RetryPolicyContext) -> bool:
    """Retry statusless provider errors (e.g. mid-stream quota/billing), but not aborts."""
    normalized = context.normalized
    if normalized.is_abort:
        return False
    if provider_quota_pause(context.error) is not None:
        return False
    if codex.is_content_guardrail_error(context.error):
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


class _SessionAffinityModel(Model):
    """Send a per-agent session id so a gateway can pin the agent's traffic.

    Self-hosted gateways keep a request on the provider key that last served its
    session when the request carries a session-id header (Bifrost's
    ``x-bf-session-id``, for example), and route every other request freely.
    Without the header consecutive turns can land on different upstream keys,
    so prompt-cache hits are lost. The value is the same per-agent id the
    OpenRouter route sends as ``session_id``.
    """

    def __init__(self, inner: Model, header: str) -> None:
        self._inner = inner
        self._header = header

    def _with_session(self, model_settings: ModelSettings) -> ModelSettings:
        session_id = _agent_session_id()
        if session_id is None:
            return model_settings
        headers = {**(model_settings.extra_headers or {}), self._header: session_id}
        return model_settings.resolve(ModelSettings(extra_headers=headers))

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
            self._with_session(model_settings),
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
        stream = self._inner.stream_response(
            system_instructions,
            input,
            self._with_session(model_settings),
            tools,
            output_schema,
            handoffs,
            tracing,
            previous_response_id=previous_response_id,
            conversation_id=conversation_id,
            prompt=prompt,
        )
        async for event in stream:
            yield event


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


def _replays_reasoning(context: ReasoningContentReplayContext) -> bool:
    """Whether a past reasoning item is sent back with its assistant message.

    The SDK does this for DeepSeek only. On OpenRouter every model can take it:
    those that continue from their earlier reasoning get it, and OpenRouter
    drops it for the rest.
    """
    model = context.model.lower()
    if model.startswith("openrouter/"):
        origin = (context.reasoning.origin_model or "").lower()
        return origin in ("", model)
    return default_should_replay_reasoning_content(context)


class _CredentialedLitellmProvider(ModelProvider):
    """LiteLLM route, bound to one endpoint's credentials when given.

    Without them LiteLLM reads its process-wide globals, which belong to the
    main model; a secondary endpoint needs its own.
    """

    def __init__(self, api_key: str | None, base_url: str | None) -> None:
        self._api_key = api_key
        self._base_url = base_url

    def get_model(self, model_name: str | None) -> Model:
        from agents.extensions.models.litellm_model import LitellmModel
        from agents.models.default_models import get_default_model

        model = model_name or get_default_model()
        if _credentials_route(model) == "azure_ai":
            from strix.llm.azure_ai import install_header_hook

            install_header_hook()
        return LitellmModel(
            model=model,
            api_key=self._api_key,
            base_url=self._base_url,
            should_replay_reasoning_content=_replays_reasoning,
        )


class StrixProvider(MultiProvider):
    """Route any non-OpenAI prefix through LiteLLM with the prefix preserved,
    so users type ``deepseek/deepseek-chat`` rather than
    ``litellm/deepseek/deepseek-chat``.

    ``api_key``/``base_url`` bind every route this provider resolves to one
    endpoint, for a secondary model (the dedupe judge) whose endpoint differs
    from the main model's process-wide defaults. ``use_responses`` picks the
    Responses API or chat completions for this provider alone, for a model (a
    sub-agent's effort model) that needs the other one from the main model's.
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        use_responses: bool | None = None,
        **kwargs: Any,
    ) -> None:
        # The SDK otherwise prefers its process-wide default client even when
        # explicit credentials were passed. A bound provider must own its client.
        if api_key is not None or base_url is not None:
            from agents.models.openai_provider import shared_http_client
            from openai import AsyncOpenAI

            kwargs["openai_client"] = AsyncOpenAI(
                api_key=api_key or "not-needed",
                base_url=base_url or os.getenv("OPENAI_BASE_URL"),
                http_client=shared_http_client(),
            )
        super().__init__(
            openai_api_key=None if "openai_client" in kwargs else api_key,
            openai_base_url=None if "openai_client" in kwargs else base_url,
            # Unless the caller chose, a custom endpoint is OpenAI-compatible,
            # i.e. chat completions; the global default is the main model's and
            # may say otherwise.
            openai_use_responses=(
                use_responses if use_responses is not None else (False if base_url else None)
            ),
            **kwargs,
        )
        self._override_api_key = api_key
        self._override_base_url = base_url
        self._override_use_responses = use_responses

    def _create_fallback_provider(self, prefix: str) -> ModelProvider:
        if prefix == "litellm":
            return _CredentialedLitellmProvider(self._override_api_key, self._override_base_url)
        if prefix == "any-llm" and self._override_api_key is not None:
            from agents.extensions.models.any_llm_provider import AnyLLMProvider

            return AnyLLMProvider(
                api_key=self._override_api_key,
                base_url=self._override_base_url,
                api=(
                    ("responses" if self._override_use_responses else "chat_completions")
                    if self._override_use_responses is not None
                    else None
                ),
            )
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
        slug = codex.subscription_model(model_name)
        # The settings use 0 for no bound.
        idle_timeout = float(llm.stream_idle_timeout) or None
        first_event_timeout = float(llm.stream_first_event_timeout) or None
        total_timeout = float(llm.stream_total_timeout) or None
        if slug:
            # The ChatGPT subscription backend is always streamed; it has no
            # non-streaming mode to fall back to, so LLM_DISABLE_STREAMING
            # does not apply here.
            model: Model = request_log.RequestLoggingModel(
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
            if llm.session_affinity_header:
                model = _SessionAffinityModel(model, llm.session_affinity_header)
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
    policy=_unless_out_of_quota(
        retry_policies.any(
            retry_policies.provider_suggested(),
            retry_policies.network_error(),
            retry_policies.http_status((429, 500, 502, 503, 504)),
            _retry_statusless_provider_errors,
        )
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
    if codex.subscription_model(llm.model):
        if llm.model_connections or (
            settings.dedupe.model and not codex.subscription_model(settings.dedupe.model)
        ):
            _configure_litellm_compatibility()
        return
    _configure_litellm_compatibility()
    _configure_attribution(llm.model)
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
    connection = settings.llm.model_connections.get(model_name)
    api_type = connection.api_type if connection else settings.llm.api_type
    if api_type is not None:
        return api_type
    if _RESPONSES_ENDPOINT in _catalog_supported_endpoints(model_name):
        return "responses"
    return "chat_completions"


def _catalog_supported_endpoints(model_name: str) -> list[str]:
    entry = _catalog_entry(model_name)
    endpoints = entry.get("supported_endpoints") if entry else None
    return [str(e) for e in endpoints] if isinstance(endpoints, list) else []


def resolve_effort_models(main_model: str, settings: Settings) -> list[str]:
    """``STRIX_EFFORT_LLMS``: the sub-agent models from lowest to highest effort.

    A model without an explicit connection uses the main model's connection,
    so one that those credentials cannot serve is refused.
    """
    if main_model in settings.llm.model_connections:
        raise ValueError(
            "Configure the main model with LLM_API_KEY and LLM_API_BASE, "
            "not STRIX_MODEL_CONNECTIONS"
        )
    names = settings.llm.effort_models
    check_same_provider(names, main_model, settings, setting="STRIX_EFFORT_LLMS")
    return names


def check_same_provider(
    names: Sequence[str], main_model: str, settings: Settings, *, setting: str
) -> None:
    """Refuse a model that the main model's key and base URL cannot serve."""
    for name in names:
        if name in settings.llm.model_connections:
            if codex.subscription_model(name):
                raise ValueError(f"{setting}: subscription models cannot use model connections")
            continue
        # Only an unwrapped chatgpt/ model uses the subscription client.
        if codex.auth_mode(name) != codex.auth_mode(main_model) or not (
            settings.llm.api_base or _credentials_route(name) == _credentials_route(main_model)
        ):
            raise ValueError(
                f"{setting}={name} is on a different provider than "
                f"STRIX_LLM={main_model}. It uses the main model's key and endpoint, "
                "so both must be on the same provider."
            )


def provider_for_model(model_name: str, settings: Settings) -> StrixProvider:
    """Provider for a second model, which may need the other API from the main model's."""
    connection = settings.llm.model_connections.get(model_name)
    if connection:
        return StrixProvider(
            api_key=connection.api_key,
            base_url=connection.api_base,
            use_responses=resolve_api_type(model_name, settings) == "responses",
        )
    return StrixProvider(use_responses=resolve_api_type(model_name, settings) == "responses")


def _credentials_route(model_name: str) -> str:
    """The provider whose credentials the model uses, under any SDK adapter prefix."""
    name = model_name.strip().lower()
    adapter, sep, rest = name.partition("/")
    if sep and adapter in {"litellm", "any-llm"}:
        name = rest
    prefix, _, rest = name.partition("/")
    return prefix if rest else "openai"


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


# Agent ids are 8 hex characters and can repeat across runs; a session id a
# gateway pins a provider or key to must not, so each agent gets its own UUID.
# Shared by the OpenRouter ``session_id`` body field and the session-affinity
# header, so an agent keeps one identity on either route.
_AGENT_SESSION_IDS: dict[str, str] = {}


def _agent_session_id() -> str | None:
    """The calling agent's session id, or ``None`` outside an agent run."""
    agent_id = request_log.current_call_context().agent_id
    if not agent_id:
        return None
    return _AGENT_SESSION_IDS.setdefault(agent_id, str(uuid.uuid4()))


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
            if load_settings().llm.openrouter_sticky_sessions:
                session_id = _agent_session_id()
                if session_id:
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


APP_ATTRIBUTION_HEADERS = {
    "HTTP-Referer": "https://strix.ai",
    "X-Title": "Strix",
}

OPENROUTER_ATTRIBUTION_HEADERS = {
    **APP_ATTRIBUTION_HEADERS,
    "X-OpenRouter-Categories": "security,agent-framework",
}


def is_openrouter_model(model_name: str | None) -> bool:
    return bool(model_name) and "openrouter/" in (model_name or "").strip().lower()


def is_vercel_ai_gateway_model(model_name: str | None) -> bool:
    return (model_name or "").strip().lower().startswith("vercel_ai_gateway/")


def attribution_headers(model_name: str | None) -> dict[str, str]:
    if is_openrouter_model(model_name):
        return OPENROUTER_ATTRIBUTION_HEADERS
    if is_vercel_ai_gateway_model(model_name):
        return APP_ATTRIBUTION_HEADERS
    return {}


def _configure_attribution(model_name: str | None) -> None:
    import litellm

    current: object = litellm.headers
    existing: dict[str, str] = current if isinstance(current, dict) else {}
    remaining = {k: v for k, v in existing.items() if k not in OPENROUTER_ATTRIBUTION_HEADERS}
    litellm.headers = {**remaining, **attribution_headers(model_name)} or None  # type: ignore[assignment]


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

    from strix.report.state import async_litellm_cost_callback, sync_litellm_cost_callback

    for bucket_name, callback in (
        ("success_callback", sync_litellm_cost_callback),
        ("_async_success_callback", async_litellm_cost_callback),
    ):
        bucket = getattr(litellm, bucket_name, None)
        if isinstance(bucket, list) and callback not in bucket:
            bucket.append(callback)


def _configure_litellm_default(name: str, value: str) -> None:
    """Set LiteLLM's module-level defaults without adding a provider wrapper."""
    import litellm

    setattr(litellm, name, value)


def uses_chat_completions_tool_schema(model_name: str, settings: Settings) -> bool:
    """Return whether the resolved SDK route can only receive JSON function tools."""
    if codex.subscription_model(model_name):
        return False
    model = model_name.strip().lower()
    if "/" in model and not model.startswith("openai/"):
        return True
    return resolve_api_type(model_name, settings) == "chat_completions"


def supports_strict_tool_schemas(model_name: str, api_base: str | None = None) -> bool:
    """Return whether the route accepts strict tool schemas for Strix's toolset.

    Claude caps a request at 20 strict tools and 16 union-typed parameters
    across all strict schemas. Strix ships ~30 tools and the strict dialect
    turns every optional parameter into a nullable union, so both caps are
    exceeded and the request is rejected outright.

    Azure-hosted DeepSeek rejects mixed strictness, and gateways can route
    DeepSeek to Azure without exposing the upstream provider. Disable strict
    schemas for DeepSeek on every route and for Azure deployment aliases.
    """
    name = model_name.strip().lower()
    if "deepseek" in name or any(marker in name for marker in _ANTHROPIC_MODEL_MARKERS):
        return False
    return not _is_azure_route(name, api_base)


def _is_azure_route(model_name: str, api_base: str | None) -> bool:
    if _credentials_route(model_name) in {"azure", "azure_ai"}:
        return True
    host = (urlparse(api_base).hostname or "").lower() if api_base else ""
    return host.endswith(_AZURE_HOST_SUFFIXES)


def model_supports_reasoning(model_name: str) -> bool:
    """Return whether to send the model a reasoning effort.

    LiteLLM's catalog trails new models, and lists few under ``openrouter/``. A model
    it routes but has no entry for is sent the effort: LiteLLM then forwards or drops
    it by provider.
    """
    entry = _catalog_entry(model_name)
    if entry is None:
        return routes_through_litellm(model_name)
    return bool(entry.get("supports_reasoning"))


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
_AZURE_HOST_SUFFIXES = (".openai.azure.com", ".services.ai.azure.com", ".models.ai.azure.com")


def is_claude_model(model_name: str) -> bool:
    return "claude" in (model_name or "").strip().lower()


def routes_through_litellm(model_name: str | None) -> bool:
    """Whether :class:`StrixProvider` sends this model through LiteLLM.

    Bare names and the ``openai/``/``any-llm/`` prefixes are served by the SDK's
    own clients, which raise ``TypeError`` on request fields they do not know,
    so LiteLLM-only fields must not be attached there. A bare ``claude-...``
    name is exactly that case: an ``LLM_API_BASE`` pointing at an
    OpenAI-compatible gateway in front of Claude.
    """
    name = (model_name or "").strip()
    if not name or codex.subscription_model(name):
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
