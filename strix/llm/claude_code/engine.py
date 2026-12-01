"""``ClaudeCodeEngine``: every Strix agent on its own headless ``claude -p`` worker.

Design: docs/design/claude-code-backend.md §0, §4, §5, §7, §8.2. The engine plugs into the
seam in :mod:`strix.core.engine`; the agent loop, coordinator, recovery and budget
handling in ``strix.core.execution`` are unchanged. Per agent it keeps one
:class:`AgentWorker`: the ``ClaudeCodeProcess``, the MCP tool bridge serving the
agent's ``FunctionTool`` objects, the per-cycle state, the mirror session and the
usage accounting. A cycle is one :class:`ClaudeCodeRunStream`.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
import uuid
from typing import TYPE_CHECKING, Any, Final, Literal, cast

from agents.model_settings import ModelSettings
from agents.models.interface import ModelTracing
from agents.sandbox import SandboxAgent
from agents.sandbox.manifest import Manifest

from strix.agents.factory import materialize_agent_tools, render_sdk_instructions
from strix.agents.prompt import CACHE_POINT
from strix.config import claude_code as cc_config
from strix.config import load_settings
from strix.core.agents import coordinator_from_context
from strix.core.hooks import BudgetPausedError
from strix.llm.claude_code.errors import (
    ClaudeCodeProcessError,
    ClaudeCodeProtocolError,
    ClaudeCodeRateLimitError,
    ClaudeCodeResumeUnavailableError,
    ClaudeCodeTimeoutError,
)
from strix.llm.claude_code.events import EventAdapter
from strix.llm.claude_code.mirror import MirrorSession, bridged_tool_call
from strix.llm.claude_code.oneshot import ClaudeCodeOneShotModel
from strix.llm.claude_code.oneshot import default_argv as oneshot_argv
from strix.llm.claude_code.process import ClaudeCodeProcess
from strix.llm.claude_code.protocol import ResultMessage, hook_matcher
from strix.llm.claude_code.registry import (
    REGISTRY_FILENAME,
    SessionEntry,
    SessionRegistry,
    Summarizer,
    prompt_sha256,
    reconstruct_from_mirror,
)
from strix.llm.claude_code.run_stream import AUTO_RESUME_TEXT, RETRY_TEXT, ClaudeCodeRunStream
from strix.llm.claude_code.tool_bridge import (
    SERVER_NAME,
    TOOL_USE_ID_META_KEY,
    CycleState,
    StrixMcpBridge,
)
from strix.llm.claude_code.usage import AgentUsage, UsageMeter
from strix.llm.compaction import _SUMMARY_INSTRUCTIONS, _checkpoint_item, _extract_text
from strix.report.state import get_global_report_state
from strix.runtime.deferred_session import DeferredSandboxSession


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Sequence
    from pathlib import Path

    from agents import RunConfig
    from agents.items import TResponseInputItem
    from agents.lifecycle import RunHooks
    from agents.memory import Session

    from strix.config.settings import Settings
    from strix.llm.claude_code.protocol import (
        JsonObject,
        RateLimitEvent,
        RateLimitInfo,
        StreamMessage,
        SystemInit,
    )
    from strix.llm.claude_code.tool_bridge import ToolCallRecord


logger = logging.getLogger(__name__)

__all__ = [
    "POST_COMPACT_CALLBACK",
    "POST_TOOL_USE_CALLBACK",
    "PRE_COMPACT_CALLBACK",
    "AgentWorker",
    "ClaudeCodeEngine",
]

POST_TOOL_USE_CALLBACK: Final = "strix_post"
PRE_COMPACT_CALLBACK: Final = "strix_precompact"
POST_COMPACT_CALLBACK: Final = "strix_postcompact"
_TOOL_MATCHER: Final = f"mcp__{SERVER_NAME}__.*"
_REGISTRATION_WAIT_S: Final = 30.0
_SETTLE_TIMEOUT_S: Final = 30.0
_INTERRUPT_TIMEOUT_S: Final = 10.0
DEFAULT_HIBERNATION_IDLE_S: Final = 600.0
DEFAULT_RATE_LIMIT_BUFFER_S: Final = 30.0
_PARKED_STATUSES: Final = frozenset({"waiting", "budget_paused"})
_RECOVERED_RESULT_MAX_CHARS: Final = 8_000


def is_weekly_rate_limit_window(window: str | None) -> bool:
    """Weekly rate-limit windows always stop rather than sleeping for days (§7)."""
    if not window:
        return False
    lowered = window.lower()
    return lowered == "seven_day" or "week" in lowered or "7d" in lowered or "seven_day" in lowered


def _format_recovered_tool_results(records: list[ToolCallRecord]) -> str:
    lines = [
        "[Recovered tool results]",
        "The previous worker process exited before receiving these completed tool results:",
    ]
    for rec in records:
        text_parts = [
            str(block.get("text", ""))
            for block in rec.content
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        summary = "\n".join(p for p in text_parts if p).strip() or str(rec.output)
        if len(summary) > _RECOVERED_RESULT_MAX_CHARS:
            summary = summary[:_RECOVERED_RESULT_MAX_CHARS] + "\n[truncated]"
        lines.append(f"- {rec.name} ({rec.call_id}): {summary}")
    return "\n".join(lines)


class AgentWorker:
    """One Strix agent's Claude Code worker and its per-cycle state."""

    def __init__(
        self,
        engine: ClaudeCodeEngine,
        *,
        agent_id: str,
        agent: Any,
        context: dict[str, Any],
        mirror: MirrorSession | None,
    ) -> None:
        self.engine = engine
        self.agent_id = agent_id
        self.agent = agent
        self.context = context
        self.mirror = mirror
        self.meter = engine.meter
        self.is_root = context.get("parent_id") is None
        self.model, self.cli_model, self.effort = engine.role_config(is_root=self.is_root)
        self.cycle = CycleState()
        self.events = EventAdapter(agent)
        name = getattr(agent, "name", None)
        self.usage = AgentUsage(
            meter=engine.meter,
            agent_id=agent_id,
            agent_name=name if isinstance(name, str) else None,
            model=self.model,
        )
        entry = engine.registry.get(agent_id)
        if entry is not None:
            self.session_id = entry.session_id
            self.resume_existing = entry.persisted
            self.hibernated = entry.hibernated
            self._stored_prompt_hash: str | None = entry.prompt_hash
            self.usage.resolved_model = entry.resolved_model
            self._resume_mismatch_reason: str | None = self._env_mismatch_reason(entry)
        else:
            self.session_id = str(uuid.uuid4())
            self.resume_existing = False
            self.hibernated = False
            self._stored_prompt_hash = None
            self._resume_mismatch_reason = None
        self.process: ClaudeCodeProcess | None = None
        self.bridge: StrixMcpBridge | None = None
        self.stream: ClaudeCodeRunStream | None = None
        self.turn_open = False
        self.dead: BaseException | None = None
        self.idle_since: float | None = None
        self._init_checked = False
        self._awaiting_resume_init = False
        self._last_cycle_failed = False
        self._carry: list[dict[str, Any]] = []
        self._cycle_tool_records: list[ToolCallRecord] = []
        self._confirmed_tool_results: set[str] = set()
        self._recovered_tool_results: list[ToolCallRecord] = []
        self._registered: dict[str, asyncio.Event] = {}
        self._background: set[asyncio.Task[Any]] = set()
        self._kill: asyncio.Task[int | None] | None = None
        self._start_lock = asyncio.Lock()

    def _env_mismatch_reason(self, entry: SessionEntry) -> str | None:
        if not entry.persisted:
            return None
        if entry.config_dir != self.engine.config_dir:
            return f"CLAUDE_CONFIG_DIR changed ({entry.config_dir!r} -> {self.engine.config_dir!r})"
        if entry.cwd is not None and entry.cwd != str(self.engine.cwd):
            return f"worker cwd changed ({entry.cwd!r} -> {str(self.engine.cwd)!r})"
        if entry.model and entry.model != self.model:
            return f"model changed ({entry.model!r} -> {self.model!r})"
        return None

    # -- process lifecycle -------------------------------------------------------------

    async def ensure_started(self, run_config: RunConfig, max_turns: int) -> None:
        """Spawn the worker on first use (after the sandbox is ready, design §3.2 step 3)."""
        async with self._start_lock:
            if self.dead is not None or (self.process is not None and not self.process.running):
                await self.recover()
            if self.process is not None:
                return
            if self.resume_existing and self._resume_mismatch_reason is not None:
                await self._switch_to_fallback_session(self._resume_mismatch_reason)
            await self.engine.enforce_process_cap(reserve=1, exclude=self.agent_id)
            sandbox = await self._ready_sandbox(run_config)
            tools = materialize_agent_tools(self.agent, sandbox)
            self.bridge = StrixMcpBridge(
                agent=self.agent,
                context=self.context,
                tools=tools,
                cycle=self.cycle,
                mirror=self.mirror,
                notices=self,
                on_tool_result=self._on_tool_result,
                max_budget_usd=lambda: self.meter.max_budget_usd,
                record_tool_timings=self.meter.record_tool_timings,
            )
            prompt_file, prompt_hash = await self.engine.write_system_prompt_with_hash(
                self.agent_id, self.agent, sandbox, context=self.context
            )
            await self._spawn_process(
                prompt_file=prompt_file,
                prompt_hash=prompt_hash,
                max_turns=max_turns,
                allow_resume_fallback=True,
            )

    async def _spawn_process(
        self,
        *,
        prompt_file: Path,
        prompt_hash: str,
        max_turns: int,
        allow_resume_fallback: bool,
    ) -> None:
        resuming = self.resume_existing
        snapshot: str | None = (
            "off"
            if resuming
            and self._stored_prompt_hash is not None
            and self._stored_prompt_hash != prompt_hash
            else None
        )
        argv = self.engine.worker_argv(
            prompt_file,
            model=self.cli_model,
            effort=self.effort,
            max_turns=max_turns,
            system_prompt_snapshot=snapshot,
            **self.engine.session_args(self),
        )
        process = ClaudeCodeProcess(
            argv,
            env=self.engine.env,
            cwd=self.engine.cwd,
            mcp_handler=self._on_mcp,
            hook_handler=self.on_hook,
            expected_session_id=self.session_id,
        )
        await process.start()
        self.process = process
        self.usage.new_session()
        try:
            await process.initialize(hooks=self.engine.hooks())
        except (ClaudeCodeProcessError, ClaudeCodeResumeUnavailableError) as exc:
            await process.kill()
            self.process = None
            if resuming and allow_resume_fallback:
                await self._switch_to_fallback_session(str(exc))
                await self._spawn_process(
                    prompt_file=prompt_file,
                    prompt_hash=prompt_hash,
                    max_turns=max_turns,
                    allow_resume_fallback=False,
                )
                return
            self.dead = exc
            raise
        except BaseException as exc:
            self.dead = exc
            await process.kill()
            raise
        self._awaiting_resume_init = resuming
        self.resume_existing = True
        self.hibernated = False
        self.idle_since = None
        self._stored_prompt_hash = prompt_hash
        self._init_checked = False
        self.engine.record_session_started(self, prompt_hash=prompt_hash)
        self.engine.ensure_reaper()
        logger.info(
            "claude-code worker for agent %s %s (pid %s, session %s)",
            self.agent_id,
            "resumed" if resuming else "started",
            process.pid,
            self.session_id,
        )

    async def _switch_to_fallback_session(
        self, reason: str, *, max_item_id: int | None = None
    ) -> None:
        """Abandon an unavailable ``--resume`` session and seed a fresh one from the mirror."""
        old_id = self.session_id
        logger.warning(
            "Claude Code --resume unavailable for agent %s (session %s: %s); "
            "starting a new session with lossy reconstruction from the mirror.",
            self.agent_id,
            old_id,
            reason,
        )
        seed = await reconstruct_from_mirror(
            self.mirror,
            model=self.usage.resolved_model or self.model,
            keep_tokens=self.engine.settings.context.keep_tokens,
            summarizer=self.engine.summarize_for_fallback,
            max_item_id=max_item_id,
        )
        if seed:
            self._carry = [*seed, *self._carry]
        self.session_id = str(uuid.uuid4())
        self.resume_existing = False
        self.hibernated = False
        self._resume_mismatch_reason = None
        self._awaiting_resume_init = False
        self._init_checked = False
        self.usage.resolved_model = None
        self.engine.registry.upsert(
            self.agent_id,
            SessionEntry(
                session_id=self.session_id,
                model=self.model,
                resolved_model=None,
                effort=self.effort,
                config_dir=self.engine.config_dir,
                cwd=str(self.engine.cwd),
                cli_version=self.engine.cli_version,
                hibernated=False,
                prompt_hash=self._stored_prompt_hash,
                persisted=False,
            ),
        )

    async def fallback_from_resume_error(
        self,
        exc: BaseException,
        blocks: list[dict[str, Any]],
        *,
        pre_watermark: int | None = None,
    ) -> bool:
        """Handle a ``--resume`` failure discovered on the first turn (wrong session id or
        immediate exit before ``system/init``). Returns True when the caller should retry."""
        if not self._awaiting_resume_init:
            return False
        if not isinstance(exc, ClaudeCodeResumeUnavailableError | ClaudeCodeProcessError):
            return False
        async with self._start_lock:
            if self.process is not None:
                with contextlib.suppress(Exception):
                    await self.process.kill()
                self.process = None
            self.dead = None
            self.turn_open = False
            await self._switch_to_fallback_session(str(exc), max_item_id=pre_watermark)
            if blocks:
                self._carry = [*self._carry, *blocks]
        return True

    async def hibernate(self) -> bool:
        """Close an idle worker cleanly while keeping its session resumable (§4.6)."""
        async with self._start_lock:
            process = self.process
            if process is None or self.turn_open or self.stream is not None:
                return False
            self.process = None
            self.hibernated = True
            self.resume_existing = True
            self._init_checked = False
            self._awaiting_resume_init = False
            with contextlib.suppress(Exception):
                await process.close(interrupt=False)
            self.engine.registry.update(self.agent_id, hibernated=True)
            logger.info(
                "claude-code worker for agent %s hibernated (session %s)",
                self.agent_id,
                self.session_id,
            )
            return True

    async def _ready_sandbox(self, run_config: RunConfig) -> Any:
        sandbox_config = getattr(run_config, "sandbox", None)
        session = getattr(sandbox_config, "session", None)
        if session is None:
            session = self.context.get("sandbox_session")
        if isinstance(session, DeferredSandboxSession):
            # A deferred sandbox reports no PTY (so no write_stdin) until it is up.
            await session.resolve()
        return session

    async def recover(self) -> None:
        """Clean up a crashed worker so ``ensure_started`` respawns it with ``--resume`` (§7).

        Non-recoverable failures (protocol violation, model mismatch) are re-raised.
        """
        cause = self.dead
        if isinstance(cause, ClaudeCodeProtocolError | cc_config.ClaudeCodeConfigError):
            raise cause
        if self._kill is not None:
            with contextlib.suppress(Exception):
                await self._kill
            self._kill = None
        process = self.process
        if process is not None:
            if cause is None:
                cause = ClaudeCodeProcessError(
                    "claude exited",
                    returncode=process.returncode,
                    stderr_tail=process.stderr_tail,
                )
            with contextlib.suppress(Exception):
                await process.close(interrupt=False, grace=0, term_grace=0)
            self.process = None
        self.dead = None
        self.turn_open = False
        self._init_checked = False
        self._awaiting_resume_init = False
        logger.warning(
            "claude-code worker for agent %s crashed (%s); respawning with %s %s",
            self.agent_id,
            cause,
            "--resume" if self.resume_existing else "--session-id",
            self.session_id,
        )

    async def close(self) -> None:
        for task in list(self._background):
            task.cancel()
        if self._kill is not None:
            with contextlib.suppress(Exception):
                await self._kill
            self._kill = None
        process = self.process
        if process is not None:
            with contextlib.suppress(Exception):
                await process.close(interrupt=self.turn_open and process.running)
            self.process = None
        self.turn_open = False

    # -- cycle plumbing (used by ClaudeCodeRunStream) ------------------------------------

    def check_pause(self) -> None:
        """``on_llm_start``'s park check, right before the cycle's first model call."""
        error = self.meter.pause_error(self.context)
        if error is not None:
            raise error

    def begin_cycle(self, stream: ClaudeCodeRunStream) -> None:
        self.stream = stream
        self.idle_since = None
        self.cycle.begin_cycle()
        self._registered.clear()
        self._cycle_tool_records.clear()
        self._confirmed_tool_results.clear()

    def confirm_tool_result(self, call_id: str) -> None:
        """Record that the CLI echoed ``tool_result`` for ``call_id`` in its transcript."""
        self._confirmed_tool_results.add(call_id)

    def _stash_unconfirmed_tool_results(self) -> None:
        seen = {rec.call_id for rec in self._recovered_tool_results}
        for rec in self._cycle_tool_records:
            if rec.call_id not in self._confirmed_tool_results and rec.call_id not in seen:
                self._recovered_tool_results.append(rec)
                seen.add(rec.call_id)
        self._cycle_tool_records.clear()

    def take_recovered_tool_results(self) -> list[dict[str, Any]]:
        """Format and drain any tool results that completed after a worker crash (§7)."""
        if not self._recovered_tool_results:
            return []
        records, self._recovered_tool_results = self._recovered_tool_results, []
        return [{"type": "text", "text": _format_recovered_tool_results(records)}]

    def end_cycle(self, stream: ClaudeCodeRunStream, *, failed: BaseException | None) -> None:
        if self.stream is stream:
            self.stream = None
        self.idle_since = time.monotonic()
        # A budget park or a cancelled consumer is not a failed model request.
        self._last_cycle_failed = isinstance(failed, Exception) and not isinstance(
            failed, BudgetPausedError
        )
        if isinstance(
            failed, ClaudeCodeProcessError | ClaudeCodeTimeoutError | ClaudeCodeProtocolError
        ) or (isinstance(failed, cc_config.ClaudeCodeConfigError) and self.process is not None):
            if isinstance(failed, ClaudeCodeProcessError | ClaudeCodeTimeoutError):
                self._stash_unconfirmed_tool_results()
            # The process is gone, or alive but no longer trustworthy (its reader
            # stopped on a protocol violation, or it runs the wrong model): stop it.
            self.dead = failed
            if self.process is not None and self.process.running and self._kill is None:
                self._kill = asyncio.create_task(self.process.kill())
        elif self.process is not None and self.process.running:
            self.engine.schedule_cap_check()

    async def send_user(self, content: list[dict[str, Any]]) -> None:
        assert self.process is not None
        await self.process.send_user(content)
        self.turn_open = True

    async def receive_turn(self) -> AsyncIterator[StreamMessage]:
        assert self.process is not None
        async for message in self.process.receive_turn():
            if isinstance(message, ResultMessage):
                self.turn_open = False
            yield message

    async def settle_open_turn(
        self,
        run_config: RunConfig | None = None,
        max_turns: int | None = None,
    ) -> None:
        """Finish a turn a cancelled consumer left running, so its ``result`` is not
        mistaken for the next cycle's. Respawns on timeout/crash if ``run_config`` is given."""
        if not self.turn_open or self.process is None:
            return
        logger.info("claude-code agent %s: settling an abandoned turn", self.agent_id)
        with contextlib.suppress(Exception):
            await self.process.interrupt(timeout=_INTERRUPT_TIMEOUT_S)
        try:
            async with asyncio.timeout(_SETTLE_TIMEOUT_S):
                async for message in self.receive_turn():
                    if isinstance(message, ResultMessage):
                        self.usage.reconcile(message)
        except (TimeoutError, ClaudeCodeProcessError) as exc:
            self.dead = (
                exc
                if isinstance(exc, ClaudeCodeProcessError)
                else ClaudeCodeTimeoutError("an interrupted turn never produced a result")
            )
            if self.process is not None:
                await self.process.kill()
            await self.recover()
            if run_config is not None and max_turns is not None:
                await self.ensure_started(run_config, max_turns)

    async def take_pending(self) -> list[Any]:
        return await self.mirror.take_pending() if self.mirror is not None else []

    def carry_over(self, blocks: list[dict[str, Any]]) -> None:
        self._carry = [*self._carry, *blocks]

    def take_carry_over(self) -> list[dict[str, Any]]:
        blocks, self._carry = self._carry, []
        return blocks

    def resume_text(self) -> str:
        return RETRY_TEXT if self._last_cycle_failed else AUTO_RESUME_TEXT

    async def mirror_items(
        self, stream: ClaudeCodeRunStream | None, items: list[TResponseInputItem]
    ) -> None:
        if stream is not None:
            stream.note_mirrored(items)
        if self.mirror is None:
            return
        try:
            await self.mirror.record(items)
        except Exception:
            logger.exception("could not mirror %d item(s) for %s", len(items), self.agent_id)

    def check_init(self, init: SystemInit) -> None:
        """Design §1.3 model check; the session id is checked by the process."""
        self._awaiting_resume_init = False
        if self._init_checked:
            return
        requested = self.cli_model
        if init.model != requested and not init.model.startswith(f"claude-{requested}-"):
            env_var = (
                "STRIX_SUBAGENT_LLM"
                if not self.is_root and self.engine.has_subagent_model_override
                else "STRIX_LLM"
            )
            raise cc_config.ClaudeCodeConfigError(
                f"Claude Code runs model {init.model!r}, but {env_var} asked for {self.model!r}"
            )
        self._init_checked = True
        self.usage.resolved_model = init.model
        self.engine.note_init(self, init)

    def interrupt_soon(self) -> None:
        process = self.process
        if process is None or not self.turn_open or not process.running:
            return
        task = asyncio.create_task(self._interrupt(process))
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    async def _interrupt(self, process: ClaudeCodeProcess) -> None:
        try:
            await process.interrupt(timeout=_INTERRUPT_TIMEOUT_S)
        except Exception as exc:  # noqa: BLE001 - best effort; the turn may have ended
            logger.debug("interrupt for %s failed: %s", self.agent_id, exc)

    def cancel_tool_calls(self) -> None:
        if self.process is not None:
            self.process.cancel_inbound()

    def mark_registered(self, call_id: str) -> None:
        self._registered.setdefault(call_id, asyncio.Event()).set()

    # -- control-channel handlers -----------------------------------------------------------

    async def _on_mcp(self, server_name: str, message: JsonObject) -> JsonObject:
        bridge = self.bridge
        if bridge is None:
            raise ClaudeCodeProcessError("MCP message before the tool bridge was ready")
        if message.get("method") == "tools/call":
            params = message.get("params")
            meta = params.get("_meta") if isinstance(params, dict) else None
            call_id = meta.get(TOOL_USE_ID_META_KEY) if isinstance(meta, dict) else None
            if isinstance(call_id, str):
                # The tool_use line precedes this request on stdout; wait until the
                # cycle has registered (and mirrored) it.
                event = self._registered.setdefault(call_id, asyncio.Event())
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(event.wait(), _REGISTRATION_WAIT_S)
        with bridged_tool_call(self.mirror):
            return await bridge.handle(server_name, message)

    async def on_hook(
        self,
        callback_id: str,
        hook_input: JsonObject,
        tool_use_id: str | None,
    ) -> JsonObject:
        """Hook callbacks registered by :meth:`ClaudeCodeEngine.hooks`."""
        if callback_id == POST_TOOL_USE_CALLBACK:
            return self.cycle.post_tool_use_reply()
        if callback_id == PRE_COMPACT_CALLBACK:
            # R4 (verified live on CLI 2.1.331): for callback hooks, the CLI reads
            # ``systemMessage`` into ``executePreCompactHooks -> newCustomInstructions``,
            # which lands verbatim under ``Additional Instructions:`` in the compaction prompt.
            return {"systemMessage": _SUMMARY_INSTRUCTIONS}
        if callback_id == POST_COMPACT_CALLBACK:
            summary = hook_input.get("compact_summary")
            if isinstance(summary, str) and summary.strip():
                checkpoint = cast("TResponseInputItem", _checkpoint_item(summary.strip()))
                await self.mirror_items(self.stream, [checkpoint])
            return {}
        logger.debug("unhandled claude-code hook %s (%s)", callback_id, tool_use_id)
        return {}

    async def _on_tool_result(self, record: ToolCallRecord) -> None:
        item = self.events.tool_output(record)
        stream = self.stream
        await self.mirror_items(stream, [self.events.mirror_item(item)])
        if self.dead is not None or self.process is None or not self.process.running:
            if record.executed and all(
                r.call_id != record.call_id for r in self._recovered_tool_results
            ):
                self._recovered_tool_results.append(record)
        elif record.executed:
            self._cycle_tool_records.append(record)
        if stream is not None:
            stream.on_tool_result(record, item)

    # -- NoticeSource (tool bridge) ------------------------------------------------------

    def drain(self) -> list[str]:
        """Warnings for the model call that follows the tool batch now finishing."""
        stream = self.stream
        turns = stream.turns if stream is not None else 0
        return self.meter.next_call_notices(self.context, turns_used=turns + 1)


class ClaudeCodeEngine:
    """:class:`~strix.core.engine.AgentEngine` for ``STRIX_LLM=claude-code/<model>``."""

    name = "claude-code"
    supports_strix_compaction = False

    def __init__(
        self,
        *,
        model: str,
        meter: UsageMeter,
        state_dir: Path,
        settings: Settings | None = None,
        subagent_model: str | None = None,
        subagent_reasoning_effort: str | None = None,
        binary: str | Path | None = None,
        command_prefix: Sequence[str] = (),
        hibernation_idle_seconds: float = DEFAULT_HIBERNATION_IDLE_S,
        summarizer: Summarizer | None = None,
        status_sink: Callable[[str], None] | None = None,
        rate_limit_buffer_seconds: float = DEFAULT_RATE_LIMIT_BUFFER_S,
        clock: Callable[[], float] | None = None,
    ) -> None:
        cli_model = cc_config.cli_model(model)
        if cli_model is None:
            raise ValueError(f"{model!r} is not a claude-code/<model> name")
        self.settings = settings or load_settings()
        self.model = model
        self.cli_model = cli_model
        raw_sub = (
            subagent_model
            if subagent_model is not None
            else (getattr(self.settings.llm, "subagent_model", None) or "")
        ).strip()
        if raw_sub:
            cc_config.validate_subagent_llm(model, raw_sub)
            sub_cli = cc_config.cli_model(raw_sub)
            assert sub_cli is not None
            self.subagent_model = raw_sub
            self.subagent_cli_model = sub_cli
            self.has_subagent_model_override = True
        else:
            self.subagent_model = model
            self.subagent_cli_model = cli_model
            self.has_subagent_model_override = False
        self.meter = meter
        cc = self.settings.claude_code
        self.binary = str(binary) if binary is not None else str(cc_config.resolve_binary(cc))
        self.command_prefix = list(command_prefix)
        self.cwd = state_dir / "claude-code"
        self.tmp_dir = self.cwd / "tmp"
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self.env = cc_config.worker_env(self.settings, tmp_dir=self.tmp_dir)
        self.config_dir: str | None = self.env.get("CLAUDE_CONFIG_DIR")
        self.effort = cc_config.effort_for(self.settings.llm.reasoning_effort)
        raw_sub_effort = (
            subagent_reasoning_effort
            if subagent_reasoning_effort is not None
            else getattr(self.settings.llm, "subagent_reasoning_effort", None)
        )
        self.subagent_effort = (
            cc_config.effort_for(raw_sub_effort, env_var="STRIX_SUBAGENT_REASONING_EFFORT")
            if raw_sub_effort is not None
            else self.effort
        )
        self.cost_basis = cc.cost
        self.max_processes = cc.max_processes
        self.hibernation_idle_seconds = hibernation_idle_seconds
        self.rate_limit_buffer_seconds = rate_limit_buffer_seconds
        self._clock: Callable[[], float] = clock or time.time
        self._summarizer = summarizer
        self._status_sink = status_sink
        self.registry = SessionRegistry(state_dir / REGISTRY_FILENAME)
        self.resolved_model: str | None = None
        self.subagent_resolved_model: str | None = None
        self.cli_version: str | None = None
        self.last_rate_limit: RateLimitInfo | None = None
        self._refusal_count = 0
        self._workers: dict[str, AgentWorker] = {}
        self._reaper_task: asyncio.Task[None] | None = None
        self._rate_limit_timer: asyncio.Task[None] | None = None
        self._rate_limit_wake_at: float = 0.0
        self._maintenance_tasks: set[asyncio.Task[Any]] = set()

    def role_config(self, *, is_root: bool) -> tuple[str, str, str]:
        """Return ``(configured_model, cli_model, effort)`` for a root or subagent worker."""
        if is_root:
            return self.model, self.cli_model, self.effort
        return self.subagent_model, self.subagent_cli_model, self.subagent_effort

    # -- AgentEngine --------------------------------------------------------------------

    def open_session(self, agent_id: str, db_path: Path) -> MirrorSession:
        return MirrorSession(agent_id, db_path)

    def run_streamed(
        self,
        agent: Any,
        *,
        input: Any,  # noqa: A002 - mirrors Runner.run_streamed
        run_config: RunConfig,
        context: dict[str, Any],
        max_turns: int,
        session: Session | None,
        hooks: RunHooks[dict[str, Any]] | None,  # noqa: ARG002 - the UsageMeter replaces them
    ) -> ClaudeCodeRunStream:
        agent_id = context.get("agent_id")
        if not isinstance(agent_id, str) or not agent_id:
            raise ValueError("Claude Code engine needs context['agent_id']")
        worker = self._workers.get(agent_id)
        if worker is None:
            mirror = session if isinstance(session, MirrorSession) else None
            if session is not None and mirror is None:
                logger.warning(
                    "agent %s has a plain session; open it with the engine to mirror it",
                    agent_id,
                )
            worker = AgentWorker(
                self, agent_id=agent_id, agent=agent, context=context, mirror=mirror
            )
            self._workers[agent_id] = worker
        else:
            worker.agent = agent
            worker.context = context
            if isinstance(session, MirrorSession) and worker.mirror is None:
                worker.mirror = session
        return ClaudeCodeRunStream(
            worker, input_data=input, run_config=run_config, max_turns=max_turns
        )

    async def release(self, agent_id: str) -> None:
        worker = self._workers.pop(agent_id, None)
        if worker is not None:
            await worker.close()
            self.registry.update(agent_id, hibernated=True)

    async def aclose(self) -> None:
        if self._reaper_task is not None and not self._reaper_task.done():
            self._reaper_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._reaper_task
        self._reaper_task = None
        if self._rate_limit_timer is not None and not self._rate_limit_timer.done():
            self._rate_limit_timer.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._rate_limit_timer
        self._rate_limit_timer = None
        for task in list(self._maintenance_tasks):
            task.cancel()
        if self._maintenance_tasks:
            with contextlib.suppress(Exception):
                await asyncio.gather(*list(self._maintenance_tasks), return_exceptions=True)
            self._maintenance_tasks.clear()
        workers = list(self._workers.values())
        self._workers.clear()
        await asyncio.gather(*(w.close() for w in workers), return_exceptions=True)
        for worker in workers:
            self.registry.update(worker.agent_id, hibernated=True)

    # -- hibernation and process cap (design §4.6) ----------------------------------------

    def live_workers(self) -> list[AgentWorker]:
        return [w for w in self._workers.values() if w.process is not None and w.process.running]

    def _is_parked(self, worker: AgentWorker) -> bool:
        if worker.process is None or not worker.process.running:
            return False
        if worker.turn_open or worker.stream is not None:
            return False
        coordinator = coordinator_from_context(worker.context)
        if coordinator is not None:
            return coordinator.statuses.get(worker.agent_id) in _PARKED_STATUSES
        return worker.idle_since is not None

    async def enforce_process_cap(self, *, reserve: int = 0, exclude: str | None = None) -> int:
        """Hibernate oldest parked workers so live count stays within ``max_processes``."""
        target = max(0, self.max_processes - reserve)
        hibernated = 0
        while len(self.live_workers()) > target:
            candidates = [
                w for w in self._workers.values() if w.agent_id != exclude and self._is_parked(w)
            ]
            if not candidates:
                break
            candidates.sort(key=lambda w: w.idle_since or 0.0)
            if await candidates[0].hibernate():
                hibernated += 1
            else:
                break
        return hibernated

    def schedule_cap_check(self) -> None:
        if len(self.live_workers()) <= self.max_processes:
            return
        task = asyncio.create_task(self.enforce_process_cap(), name="claude-code-cap-check")
        self._maintenance_tasks.add(task)
        task.add_done_callback(self._maintenance_tasks.discard)

    def ensure_reaper(self) -> None:
        if self.hibernation_idle_seconds <= 0:
            return
        if self._reaper_task is not None and not self._reaper_task.done():
            return
        self._reaper_task = asyncio.create_task(
            self._reaper_loop(), name="claude-code-hibernation-reaper"
        )

    async def _reaper_loop(self) -> None:
        interval = min(30.0, max(0.02, self.hibernation_idle_seconds / 2.0))
        while self._workers:
            await asyncio.sleep(interval)
            now = time.monotonic()
            for worker in list(self._workers.values()):
                if (
                    self._is_parked(worker)
                    and worker.idle_since is not None
                    and (now - worker.idle_since) >= self.hibernation_idle_seconds
                ):
                    with contextlib.suppress(Exception):
                        await worker.hibernate()
            with contextlib.suppress(Exception):
                await self.enforce_process_cap()

    async def summarize_for_fallback(self, prompt: str) -> str | None:
        """Summarise mirror history via :class:`ClaudeCodeOneShotModel` (§4.6)."""
        if self._summarizer is not None:
            return await self._summarizer(prompt)
        prefix = list(self.command_prefix)
        binary = self.binary
        cli_model = self.cli_model
        effort = self.effort
        one_shot = ClaudeCodeOneShotModel(
            binary,
            cli_model,
            effort=effort,
            env=self.env,
            cwd=self.cwd,
            argv_builder=(
                lambda prompt_file: [
                    *prefix,
                    *oneshot_argv(
                        binary,
                        model=cli_model,
                        effort=effort,
                        system_prompt_file=prompt_file,
                    ),
                ]
            ),
        )
        response = await one_shot.get_response(
            system_instructions=None,
            input=prompt,
            model_settings=ModelSettings(),
            tools=[],
            output_schema=None,
            handoffs=[],
            tracing=ModelTracing.DISABLED,
        )
        return _extract_text(response).strip() or None

    def notify_status(self, message: str) -> None:
        """Best-effort engine status notice for the TUI / headless progress display."""
        if self._status_sink is None:
            return
        try:
            self._status_sink(message)
        except Exception:
            logger.exception("Claude Code status sink failed")

    # -- worker configuration (extension points) ------------------------------------------

    async def render_system_prompt(
        self,
        agent: Any,
        sandbox: Any = None,
        *,
        context: dict[str, Any] | None = None,
    ) -> str:
        """The agent's SDK-composed system prompt with ``<cache_point>`` removed (§2.4, §5.3).

        R5 (verified live on CLI 2.1.331): ``--append-system-prompt-file`` is concatenated
        into the same single ``system[2]`` block as ``--system-prompt-file``, so splitting
        at ``<cache_point>`` does not create a separate cached block and is not enabled.
        """
        manifest = getattr(getattr(sandbox, "state", None), "manifest", None)
        if isinstance(agent, SandboxAgent) and isinstance(manifest, Manifest):
            rendered = await render_sdk_instructions(agent, sandbox, context=context)
        else:
            instructions = getattr(agent, "instructions", None)
            if not isinstance(instructions, str):
                raise TypeError("Claude Code agents need string instructions")
            rendered = instructions
        return rendered.replace(CACHE_POINT, "")

    async def write_system_prompt(
        self,
        agent_id: str,
        agent: Any,
        sandbox: Any = None,
        *,
        context: dict[str, Any] | None = None,
    ) -> Path:
        path, _ = await self.write_system_prompt_with_hash(
            agent_id, agent, sandbox, context=context
        )
        return path

    async def write_system_prompt_with_hash(
        self,
        agent_id: str,
        agent: Any,
        sandbox: Any = None,
        *,
        context: dict[str, Any] | None = None,
    ) -> tuple[Path, str]:
        directory = self.cwd / agent_id
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "system_prompt.md"
        rendered = await self.render_system_prompt(agent, sandbox, context=context)
        path.write_text(rendered, encoding="utf-8")
        return path, prompt_sha256(rendered)

    def hooks(self) -> dict[str, list[JsonObject]]:
        """``initialize.hooks``: lifecycle stop plus Strix compaction hooks (§3.2, §5.1)."""
        return {
            "PostToolUse": [hook_matcher(_TOOL_MATCHER, [POST_TOOL_USE_CALLBACK])],
            "PreCompact": [hook_matcher("*", [PRE_COMPACT_CALLBACK])],
            "PostCompact": [hook_matcher("*", [POST_COMPACT_CALLBACK])],
        }

    def session_args(self, worker: AgentWorker) -> dict[str, str]:
        """``--resume`` for an existing session in the registry, else ``--session-id`` (§4.6)."""
        if worker.resume_existing:
            return {"resume_session_id": worker.session_id}
        return {"session_id": worker.session_id}

    def max_budget_backstop(self) -> float | None:
        """``--max-budget-usd``: the scan limit, under the stop policy only (§4.4)."""
        meter = self.meter
        if meter.budget_policy != "stop" or meter.interactive or self.cost_basis == "zero":
            return None
        return meter.max_budget_usd

    def worker_argv(
        self,
        prompt_file: Path,
        *,
        model: str | None = None,
        effort: str | None = None,
        max_turns: int,
        session_id: str | None = None,
        resume_session_id: str | None = None,
        system_prompt_snapshot: str | None = None,
    ) -> list[str]:
        return [
            *self.command_prefix,
            *cc_config.worker_argv(
                self.binary,
                model=model or self.cli_model,
                effort=effort or self.effort,
                system_prompt_file=prompt_file,
                mcp_config=cc_config.strix_mcp_config(),
                max_turns=max_turns,
                max_budget_usd=self.max_budget_backstop(),
                autocompact=self.settings.claude_code.autocompact,
                session_id=session_id,
                resume_session_id=resume_session_id,
                system_prompt_snapshot=system_prompt_snapshot,
            ),
        ]

    # -- run record & registry ------------------------------------------------------------

    def record_session_started(self, worker: AgentWorker, *, prompt_hash: str) -> None:
        existing = self.registry.get(worker.agent_id)
        created_at = (
            existing.created_at
            if existing is not None and existing.session_id == worker.session_id
            else ""
        )
        self.registry.upsert(
            worker.agent_id,
            SessionEntry(
                session_id=worker.session_id,
                model=worker.model,
                resolved_model=worker.usage.resolved_model,
                effort=worker.effort,
                config_dir=self.config_dir,
                cwd=str(self.cwd),
                cli_version=self.cli_version,
                created_at=created_at,
                hibernated=False,
                prompt_hash=prompt_hash,
                persisted=True,
            ),
        )

    def note_init(self, worker: AgentWorker, init: SystemInit) -> None:
        root_first = False
        subagent_first = False
        if worker.is_root:
            root_first = self.resolved_model is None
            self.resolved_model = self.resolved_model or init.model
        else:
            subagent_first = self.subagent_resolved_model is None
            self.subagent_resolved_model = self.subagent_resolved_model or init.model
        self.cli_version = self.cli_version or init.cli_version
        self.registry.update(
            worker.agent_id,
            model=worker.model,
            resolved_model=init.model,
            effort=worker.effort,
            cli_version=init.cli_version,
            hibernated=False,
            persisted=True,
        )
        coordinator = coordinator_from_context(worker.context)
        if coordinator is not None:
            coordinator.set_agent_model(worker.agent_id, init.model)
        unexpected = [t for t in init.tools if not t.startswith(f"mcp__{SERVER_NAME}__")]
        if unexpected:
            logger.warning(
                "claude-code agent %s sees non-Strix tools: %s", worker.agent_id, unexpected
            )
        report_state = get_global_report_state()
        if report_state is None:
            return
        report_state.record_claude_code_info(
            resolved_model=init.model if root_first else None,
            subagent_resolved_model=init.model if subagent_first else None,
            cli_version=init.cli_version,
            cost_basis=self.cost_basis,
            sessions={worker.agent_id: init.session_id},
            agent_models={worker.agent_id: init.model},
        )

    def note_refusal(self, *, count: int = 1) -> None:
        """Record model refusals / safety stops in ``run.json`` (§7)."""
        self._refusal_count += max(1, count)
        report_state = get_global_report_state()
        if report_state is not None:
            report_state.record_claude_code_info(refusals=self._refusal_count)

    def note_rate_limit(self, event: RateLimitEvent) -> None:
        """Record the latest rate-limit snapshot and notify on warning/rejection (§7)."""
        info = event.info
        self.last_rate_limit = info
        if info.warning or info.rejected:
            logger.warning(
                "Claude Code rate limit %s: %s window at %s, resets at %s",
                info.status,
                info.rate_limit_type,
                info.utilization,
                info.resets_at,
            )
            pct = f"{info.utilization * 100:.0f}%" if info.utilization is not None else "high"
            self.notify_status(
                f"Claude Code rate limit {info.status} ({info.rate_limit_type or 'window'}: {pct})"
            )
        report_state = get_global_report_state()
        if report_state is not None:
            report_state.record_claude_code_info(rate_limits=info.raw)

    # -- rate-limit wait/stop policy (§7) --------------------------------------------------

    def rate_limit_policy(self) -> Literal["wait", "stop"]:
        """Effective policy: explicit setting, else ``wait`` (interactive) or ``stop``."""
        configured = self.settings.claude_code.on_rate_limit
        if configured is not None:
            return configured
        return "wait" if self.meter.interactive else "stop"

    def _rate_limit_wait_seconds(self, error: ClaudeCodeRateLimitError) -> float | None:
        if self.rate_limit_policy() != "wait" or error.resets_at is None:
            return None
        if is_weekly_rate_limit_window(error.window):
            logger.warning(
                "Claude Code weekly rate-limit window (%s) hit; stopping rather than waiting.",
                error.window,
            )
            return None
        remaining = max(0.0, float(error.resets_at) - self._clock())
        max_wait = self.settings.claude_code.rate_limit_max_wait
        if remaining > max_wait:
            logger.warning(
                "Claude Code rate-limit reset in %.0fs exceeds max wait (%ds); stopping.",
                remaining,
                max_wait,
            )
            return None
        return remaining + self.rate_limit_buffer_seconds

    async def maybe_wait_for_rate_limit(
        self, error: ClaudeCodeRateLimitError, context: dict[str, Any]
    ) -> bool:
        """Park the scan until ``resets_at + buffer`` when policy is ``wait`` and within bounds.

        Returns ``True`` when the wait completed and the caller should replay the failed turn;
        returns ``False`` when the scan must stop with :class:`ClaudeCodeRateLimitError`.
        """
        total_wait = self._rate_limit_wait_seconds(error)
        if total_wait is None:
            return False

        wake_at = self._clock() + total_wait
        logger.warning(
            "Claude Code rate limited (%s); parking scan for %.0fs (resets at %s + %.0fs buffer).",
            error.window or "unknown",
            total_wait,
            error.resets_at,
            self.rate_limit_buffer_seconds,
        )
        self.notify_status(
            f"Rate limited ({error.window or 'window'}); waiting {int(total_wait)}s to auto-resume"
        )

        coordinator = coordinator_from_context(context)
        agent_id = context.get("agent_id")
        if coordinator is None or not isinstance(agent_id, str):
            await self._sleep_with_countdown(total_wait, error.window)
            return True

        await coordinator.pause_budget()
        epoch = coordinator.resume_epoch
        if (
            self._rate_limit_timer is None
            or self._rate_limit_timer.done()
            or wake_at > self._rate_limit_wake_at
        ):
            if self._rate_limit_timer is not None and not self._rate_limit_timer.done():
                self._rate_limit_timer.cancel()
            self._rate_limit_wake_at = wake_at
            self._rate_limit_timer = asyncio.create_task(
                self._auto_resume_after_rate_limit(coordinator, total_wait, error.window),
                name="claude-code-rate-limit-timer",
            )

        if not await coordinator.park_for_budget(agent_id):
            return False
        await coordinator.wait_for_budget_resume(agent_id, parked_epoch=epoch)
        if coordinator.budget_stopped:
            return False
        async with coordinator._lock:
            return coordinator.statuses.get(agent_id) == "running"

    async def _sleep_with_countdown(self, total_wait: float, window: str | None) -> None:
        end = time.monotonic() + max(0.0, total_wait)
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return
            step = min(left, 60.0)
            await asyncio.sleep(step)
            left = end - time.monotonic()
            if left > 1.0:
                self.notify_status(f"Rate limited ({window or 'window'}); resuming in {int(left)}s")

    async def _auto_resume_after_rate_limit(
        self, coordinator: Any, total_wait: float, window: str | None
    ) -> None:
        try:
            await self._sleep_with_countdown(total_wait, window)
            self.notify_status("Rate-limit window cleared; resuming scan")
            await coordinator.resume_budget()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Claude Code rate-limit auto-resume timer failed")
