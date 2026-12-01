"""One Strix cycle on a Claude Code worker, shaped like ``RunResultStreaming`` (§0.5, §4.3).

``execution._run_cycle`` consumes :class:`ClaudeCodeRunStream` exactly like the SDK's
stream: it iterates :meth:`stream_events`, may call :meth:`cancel` through the
coordinator, then reads ``new_items`` / ``final_output``. A cycle is one ``user``
message on the agent's long-lived ``claude -p`` process, read until its ``result``.

A pump task reads the process, so the CLI is never throttled by the consumer and
every ``tool_use`` is registered (and mirrored) before its bridged call runs.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Final

from agents.exceptions import MaxTurnsExceeded
from agents.items import ItemHelpers

from strix.core.hooks import LLM_TURN_KEY, BudgetExceededError
from strix.llm import request_log
from strix.llm.claude_code.errors import (
    ClaudeCodeAuthError,
    ClaudeCodeProcessError,
    ClaudeCodeRateLimitError,
    ClaudeCodeTimeoutError,
)
from strix.llm.claude_code.events import user_content_blocks
from strix.llm.claude_code.oneshot import ClaudeCodeTransientError, classify_failure
from strix.llm.claude_code.protocol import (
    AssistantMessage,
    RateLimitEvent,
    ResultMessage,
    StreamEvent,
    SystemInit,
    SystemMessage,
    UnknownMessage,
    UserMessage,
)
from strix.llm.claude_code.usage import _Tokens


if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from agents import RunConfig
    from agents.items import RunItem, TResponseInputItem

    from strix.core.engine import CancelMode
    from strix.llm.claude_code.engine import AgentWorker
    from strix.llm.claude_code.protocol import StreamMessage
    from strix.llm.claude_code.tool_bridge import ToolCallRecord


logger = logging.getLogger(__name__)

__all__ = ["AUTO_RESUME_TEXT", "RETRY_TEXT", "ClaudeCodeRunStream"]

# The coordinator's own auto-resume text, sent when a cycle has nothing new to say.
AUTO_RESUME_TEXT: Final = "Waiting timeout reached. Resuming execution."
RETRY_TEXT: Final = (
    "The previous model request failed before it finished and is being retried. "
    "Continue where you left off."
)
_DONE: Final = object()


@dataclass
class _PendingRequestTiming:
    """In-flight per-assistant-message timing & token snapshot for ``llm_requests[]`` (§6.3)."""

    message_id: str | None
    model: str
    started_at: datetime
    started_mono: float
    first_delta_mono: float | None = None
    finished_at: datetime | None = None
    finished_mono: float | None = None
    input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    finish_reason: str | None = None


class ClaudeCodeRunStream:
    """The subset of ``RunResultStreaming`` that Strix uses, for one cycle."""

    def __init__(
        self,
        worker: AgentWorker,
        *,
        input_data: Any,
        run_config: RunConfig,
        max_turns: int,
    ) -> None:
        self._worker = worker
        self._input = input_data
        self._run_config = run_config
        self._max_turns = max_turns
        self.run_loop_exception: BaseException | None = None
        self.new_items: list[RunItem] = []
        self.final_output: Any = None
        self.is_complete = False
        self.turns = 0
        self.result: ResultMessage | None = None
        self._queue: asyncio.Queue[Any] = asyncio.Queue()
        self._pump: asyncio.Task[None] | None = None
        self._input_items: list[TResponseInputItem] = []
        self._mirrored: list[TResponseInputItem] = []
        self._abort_error: BaseException | None = None
        self._cancelled = False
        self._last_text: str | None = None
        self._rate_limit: RateLimitEvent | None = None
        # Per-request timing state (§6.3).
        self._req_started_at: datetime | None = None
        self._req_started_mono: float | None = None
        self._req_first_delta_mono: float | None = None
        self._pending_req: _PendingRequestTiming | None = None

    # -- RunResultStreaming surface --------------------------------------------------------

    async def stream_events(self) -> AsyncIterator[Any]:
        if self._pump is None:
            self._pump = asyncio.create_task(
                self._run(), name=f"claude-code-cycle-{self._worker.agent_id}"
            )
        pump = self._pump
        try:
            while True:
                event = await self._queue.get()
                if event is _DONE:
                    break
                yield event
        finally:
            if not pump.done():
                pump.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await pump
        if not pump.cancelled() and (error := pump.exception()) is not None:
            raise error

    def cancel(self, mode: CancelMode = "immediate") -> None:
        """Coordinator interrupt (§4.7): ``immediate`` interrupts the turn now;
        ``after_turn`` lets the current tool batch finish, then ends the turn."""
        if self.is_complete:
            return
        worker = self._worker
        if mode == "after_turn":
            worker.cycle.stop_after_tools = True
            return
        self._cancelled = True
        worker.cycle.aborting = worker.cycle.aborting or "cancelled"
        worker.interrupt_soon()
        worker.cancel_tool_calls()

    def to_input_list(self) -> list[TResponseInputItem]:
        """This cycle's input plus what it produced, as already written to the mirror."""
        return [*self._input_items, *self._mirrored]

    # -- engine-side hooks -----------------------------------------------------------------

    def push(self, event: Any) -> None:
        self._queue.put_nowait(event)

    def add_item(self, item: RunItem) -> None:
        self.new_items.append(item)
        self.push(self._worker.events.created(item))

    def note_mirrored(self, items: list[TResponseInputItem]) -> None:
        self._mirrored.extend(items)

    def on_tool_result(self, record: ToolCallRecord, item: RunItem) -> None:
        self.add_item(item)
        if record.lifecycle_stop:
            self.final_output = record.output
        # Flush the assistant turn that requested this tool and prime timing for the next call.
        self._flush_pending_request()
        self._arm_request_timer()

    def abort(self, error: BaseException) -> None:
        """End the turn now (budget stop, turn backstop) and raise ``error`` after it."""
        if self._abort_error is not None:
            return
        self._abort_error = error
        self._worker.cycle.aborting = type(error).__name__
        self._worker.interrupt_soon()

    # -- per-request timing rows (§6.3) ----------------------------------------------------

    def _arm_request_timer(self) -> None:
        self._req_started_at = datetime.now(UTC)
        self._req_started_mono = time.monotonic()
        self._req_first_delta_mono = None

    def _flush_pending_request(self) -> None:
        pending = self._pending_req
        if pending is None:
            return
        self._pending_req = None
        finished_at = pending.finished_at or datetime.now(UTC)
        finished_mono = pending.finished_mono or time.monotonic()
        duration_ms = max(0, int((finished_mono - pending.started_mono) * 1000))
        ttft_ms = (
            max(0, int((pending.first_delta_mono - pending.started_mono) * 1000))
            if pending.first_delta_mono is not None
            else None
        )
        worker = self._worker
        ctx = request_log.current_call_context()
        request_log.emit(
            request_log.LlmRequestEvent(
                call_id=pending.message_id or str(uuid.uuid4()),
                route="claude-code",
                provider="anthropic",
                model=pending.model,
                api_host=None,
                streaming=True,
                outcome="success",
                status_code=200,
                provider_request_id=None,
                response_id=pending.message_id,
                error_type=None,
                error_message=None,
                started_at=pending.started_at,
                finished_at=finished_at,
                duration_ms=duration_ms,
                input_tokens=pending.input_tokens,
                output_tokens=pending.output_tokens,
                cached_input_tokens=pending.cached_input_tokens,
                total_tokens=pending.input_tokens + pending.output_tokens,
                cost_usd=pending.cost_usd if pending.cost_usd > 0 else None,
                agent_id=worker.agent_id,
                agent_name=worker.usage.agent_name,
                retry_attempt=ctx.retry_attempt,
                time_to_first_token_ms=ttft_ms,
                finish_reason=pending.finish_reason,
            )
        )

    def _emit_error_request(self, result: ResultMessage, error: BaseException) -> None:
        started_at = self._req_started_at or datetime.now(UTC)
        started_mono = self._req_started_mono or time.monotonic()
        finished_at = datetime.now(UTC)
        duration_ms = (
            result.duration_ms
            if result.duration_ms is not None
            else max(0, int((time.monotonic() - started_mono) * 1000))
        )
        worker = self._worker
        ctx = request_log.current_call_context()
        request_log.emit(
            request_log.LlmRequestEvent(
                call_id=str(uuid.uuid4()),
                route="claude-code",
                provider="anthropic",
                model=worker.usage.resolved_model or worker.model,
                api_host=None,
                streaming=True,
                outcome="error",
                status_code=result.api_error_status,
                provider_request_id=None,
                response_id=None,
                error_type=type(error).__name__,
                error_message=request_log.clean_error_message(error),
                started_at=started_at,
                finished_at=finished_at,
                duration_ms=duration_ms,
                agent_id=worker.agent_id,
                agent_name=worker.usage.agent_name,
                retry_attempt=ctx.retry_attempt,
                finish_reason=result.stop_reason,
            )
        )

    # -- the cycle -------------------------------------------------------------------------

    async def _run(self) -> None:
        worker = self._worker
        worker.begin_cycle(self)
        blocks: list[dict[str, Any]] = []
        has_real_input = False
        try:
            worker.check_pause()
            await worker.ensure_started(self._run_config, self._max_turns)
            await worker.settle_open_turn(self._run_config, self._max_turns)
            pre_watermark = (
                await worker.mirror.delivered_watermark() if worker.mirror is not None else None
            )
            notices, blocks, has_real_input = await self._compose_input()
            if self._cancelled:
                # Cancelled before the turn started: the CLI never saw this input,
                # which the mirror already counts as delivered. Carry it over.
                if has_real_input:
                    worker.carry_over(blocks)
                return
            try:
                self._arm_request_timer()
                await worker.send_user([*notices, *blocks])
                async for message in worker.receive_turn():
                    await self._handle(message)
            except BaseException as exc:
                if self.turns == 0 and await worker.fallback_from_resume_error(
                    exc, blocks if has_real_input else [], pre_watermark=pre_watermark
                ):
                    # ``--resume`` was rejected on the first turn (e.g. mismatched
                    # session_id in system/init or immediate exit): respawn with a new
                    # session seeded from the mirror and re-send the turn's blocks.
                    await worker.ensure_started(self._run_config, self._max_turns)
                    retry_blocks = worker.take_carry_over() or blocks
                    self._arm_request_timer()
                    await worker.send_user([*notices, *retry_blocks])
                    async for message in worker.receive_turn():
                        await self._handle(message)
                else:
                    raise
            self._flush_pending_request()
            await self._finish()
        except BaseException as exc:
            self._flush_pending_request()
            if (
                self.turns == 0
                and has_real_input
                and isinstance(
                    exc,
                    ClaudeCodeProcessError
                    | ClaudeCodeTimeoutError
                    | ClaudeCodeTransientError
                    | ClaudeCodeRateLimitError,
                )
            ):
                worker.carry_over(blocks)
            worker.end_cycle(self, failed=exc)
            raise
        else:
            worker.end_cycle(self, failed=None)
        finally:
            self.is_complete = True
            self._queue.put_nowait(_DONE)

    async def _compose_input(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
        """``(notices, content, has_real_input)`` of the cycle's user message (design §4.2).

        Content is any carried-over blocks, any recovered tool results from a crashed
        worker, every user item written to the mirror since the last delivery, then any
        input passed directly, one block per item with Strix's exact text.
        Turn-start notices go first, since no tool result precedes this call.
        """
        worker = self._worker
        pending = await worker.take_pending()
        direct = ItemHelpers.input_to_new_input_list(self._input) if self._input else []
        if direct:
            await worker.mirror_items(self, direct)
        self._input_items = [*pending, *direct]
        blocks = [
            *worker.take_carry_over(),
            *worker.take_recovered_tool_results(),
            *(b for item in self._input_items for b in user_content_blocks(item)),
        ]
        has_real_input = bool(blocks)
        if not blocks:
            blocks = [{"type": "text", "text": worker.resume_text()}]
        notices = worker.meter.next_call_notices(worker.context, turns_used=1)
        return [{"type": "text", "text": n} for n in notices], blocks, has_real_input

    async def _handle(self, message: StreamMessage) -> None:
        worker = self._worker
        if isinstance(message, SystemInit):
            worker.check_init(message)
        elif isinstance(message, StreamEvent):
            self._handle_stream_event(message)
        elif isinstance(message, AssistantMessage):
            if message.parent_tool_use_id is None:
                await self._on_assistant(message)
        elif isinstance(message, UserMessage):
            if message.parent_tool_use_id is None:
                for block in message.tool_results:
                    call_id = block.get("tool_use_id")
                    if isinstance(call_id, str) and call_id:
                        worker.confirm_tool_result(call_id)
        elif isinstance(message, RateLimitEvent):
            self._rate_limit = message
            worker.engine.note_rate_limit(message)
        elif isinstance(message, SystemMessage):
            self._handle_system_message(message)
        elif isinstance(message, UnknownMessage):
            self._handle_unknown_message(message)
        elif isinstance(message, ResultMessage):
            self._flush_pending_request()
            self.result = message
            worker.usage.reconcile(message)

    def _handle_stream_event(self, message: StreamEvent) -> None:
        if message.parent_tool_use_id is not None:
            return
        ev_type = message.event_type
        if ev_type == "message_start":
            self._flush_pending_request()
            self._arm_request_timer()
        elif ev_type == "content_block_delta":
            if self._req_first_delta_mono is None:
                self._req_first_delta_mono = time.monotonic()
                if self._pending_req is not None and self._pending_req.first_delta_mono is None:
                    self._pending_req.first_delta_mono = self._req_first_delta_mono
            text = message.text_delta
            if text:
                self.push(self._worker.events.text_delta(text))
        elif ev_type == "message_stop":
            if self._pending_req is not None:
                self._pending_req.finished_at = datetime.now(UTC)
                self._pending_req.finished_mono = time.monotonic()
            self._flush_pending_request()

    def _handle_system_message(self, message: SystemMessage) -> None:
        if message.subtype != "compact_boundary":
            return
        worker = self._worker
        meta = message.raw.get("compact_metadata")
        pre = meta.get("pre_tokens") if isinstance(meta, dict) else None
        post = meta.get("post_tokens") if isinstance(meta, dict) else None
        logger.info(
            "claude-code agent %s compacted its context (pre_tokens=%s, post_tokens=%s)",
            worker.agent_id,
            pre,
            post,
        )
        if pre is not None or post is not None:
            worker.engine.notify_status(
                f"Agent {worker.agent_id} compacted context ({pre} -> {post} tokens)"
            )
        else:
            worker.engine.notify_status(f"Agent {worker.agent_id} compacted context")

    def _handle_unknown_message(self, message: UnknownMessage) -> None:
        if message.type != "auth_status":
            return
        err = message.raw.get("error")
        logged_in = message.raw.get("loggedIn")
        if (isinstance(err, str) and err.strip()) or logged_in is False:
            detail = err.strip() if isinstance(err, str) and err.strip() else "not logged in"
            self.abort(
                ClaudeCodeAuthError(
                    f"Claude Code auth status error: {detail}\nRun `claude auth login` and retry."
                )
            )

    async def _on_assistant(self, message: AssistantMessage) -> None:
        worker = self._worker
        context = worker.context
        is_new = worker.usage.record_assistant(message.message_id, message.usage, message.model)
        if is_new:
            self.turns += 1
            context[LLM_TURN_KEY] = int(context.get(LLM_TURN_KEY, 0)) + 1
            if self.turns > self._max_turns:
                # Backstop for ``--max-turns`` (design §4.4).
                self.abort(MaxTurnsExceeded(f"Max turns ({self._max_turns}) exceeded"))
        self._update_request_timing(message, estimate=worker.usage.last_estimate)
        if self._abort_error is None and (error := worker.meter.stop_error(context)) is not None:
            self.abort(error)
        message_id = message.message_id or ""
        for block in message.content:
            kind = block.get("type")
            if kind == "text":
                text = block.get("text")
                if isinstance(text, str) and text:
                    self._last_text = text
                    item = worker.events.message(text, message.message_id)
                    self.add_item(item)
                    await worker.mirror_items(self, [worker.events.mirror_item(item)])
            elif kind == "tool_use":
                call_id = block.get("id")
                name = block.get("name")
                if not isinstance(call_id, str) or not isinstance(name, str):
                    continue
                worker.cycle.register_tool_use(message_id, call_id)
                tool_item = worker.events.tool_call(call_id, name, block.get("input") or {})
                self.add_item(tool_item)
                await worker.mirror_items(self, [worker.events.mirror_item(tool_item)])
                worker.mark_registered(call_id)

    def _update_request_timing(self, message: AssistantMessage, *, estimate: float) -> None:
        worker = self._worker
        model = worker.usage.resolved_model or message.model or worker.model
        if self._pending_req is not None and self._pending_req.message_id != message.message_id:
            self._flush_pending_request()
        if self._pending_req is None:
            self._pending_req = _PendingRequestTiming(
                message_id=message.message_id,
                model=model,
                started_at=self._req_started_at or datetime.now(UTC),
                started_mono=self._req_started_mono or time.monotonic(),
                first_delta_mono=self._req_first_delta_mono,
            )
        tokens = _Tokens.of(message.usage or {})
        input_total = tokens.input + tokens.cache_write + tokens.cache_read
        pending = self._pending_req
        pending.input_tokens = max(pending.input_tokens, input_total)
        pending.cached_input_tokens = max(pending.cached_input_tokens, tokens.cache_read)
        pending.output_tokens = max(pending.output_tokens, tokens.output)
        pending.cost_usd += estimate
        if message.stop_reason:
            pending.finish_reason = message.stop_reason
        pending.finished_at = datetime.now(UTC)
        pending.finished_mono = time.monotonic()

    async def _finish(self) -> None:
        if self._abort_error is not None:
            raise self._abort_error
        result = self.result
        if result is None or self._cancelled:
            return
        if result.stop_reason == "refusal" or (
            result.safety_stops > 0 and (result.is_error or result.stop_reason is None)
        ):
            # ``execution._structured_provider_refusal`` fails the agent from this item.
            self._worker.engine.note_refusal(count=max(1, result.safety_stops))
            text = (result.result or "").strip() or "The model provider refused this request."
            self.new_items.append(self._worker.events.refusal(text))
            return
        if result.safety_stops > 0:
            self._worker.engine.note_refusal(count=result.safety_stops)
        if result.subtype == "error_max_turns":
            raise MaxTurnsExceeded(f"Max turns ({self._max_turns}) exceeded")
        if result.subtype == "error_max_budget_usd":
            raise BudgetExceededError(
                f"Claude Code session budget reached (spent ${result.total_cost_usd or 0:.4f})"
            )
        error = classify_failure(result, self._rate_limit)
        if error is not None:
            if self.turns == 0:
                self._emit_error_request(result, error)
            if isinstance(error, ClaudeCodeRateLimitError):
                waited = await self._worker.engine.maybe_wait_for_rate_limit(
                    error, self._worker.context
                )
                if waited:
                    raise ClaudeCodeTransientError(
                        f"rate-limit window cleared; replaying turn ({error})",
                        status_code=429,
                    )
            raise error
        if self.final_output is None:
            self.final_output = result.result if result.result is not None else self._last_text
