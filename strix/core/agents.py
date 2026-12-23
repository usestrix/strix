# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""SDK-native state for Strix's addressable agent graph."""

from __future__ import annotations

import asyncio
import json
import logging
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast

from strix.core.sessions import session_write_lock
from strix.llm.provider_errors import SIGN_IN_LOST


if TYPE_CHECKING:
    from collections.abc import Callable

    from agents.items import TResponseInputItem
    from agents.memory import Session

    from strix.core.action_approvals import ActionApprovalGuard
    from strix.llm.provider_errors import SignInLoss

logger = logging.getLogger(__name__)

Status = Literal["running", "waiting", "completed", "stopped", "crashed", "failed", "budget_paused"]

BudgetPolicy = Literal["stop", "pause"]

TERMINAL_STATUSES: frozenset[str] = frozenset({"completed", "stopped", "crashed", "failed"})

# Agents that still have work to do or to wake up for. A parked agent is mid-task:
# a scan is not finished while one exists, and it can be stopped like any other.
ACTIVE_STATUSES: frozenset[str] = frozenset({"running", "waiting", "budget_paused"})

_SIGN_IN_POLL_S = 0.25

# Why an agent parked. The user can message any agent, so this - not the agent's
# position in the tree - decides whether waiting is bounded: only an agent waiting
# on other agents is re-checked on a timer.
WaitKind = Literal["user", "agents", "stalled"]


def _duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    return f"{seconds // 60}m{seconds % 60:02d}s" if seconds >= 60 else f"{seconds}s"


@dataclass(slots=True)
class AgentRuntime:
    # Effective route for this run; a resumed agent's saved effort model may be gone.
    model: str | None = None
    session: Session | None = None
    task: asyncio.Task[Any] | None = None
    stream: Any | None = None
    interrupt_on_message: bool = False
    # Whether the agent's loop parks after a terminal state and can be woken by a
    # later message. A non-interactive loop returns instead, so once such an
    # agent is terminal nothing will ever read its mailbox again.
    resumable: bool = True
    wake: asyncio.Event = field(default_factory=asyncio.Event)
    mailbox: list[dict[str, Any]] = field(default_factory=list)
    user_wake_required: bool = False


class AgentCoordinator:
    """Single owner for graph state, SDK runtimes, messages, and resume snapshots."""

    def __init__(self) -> None:
        self.action_approvals: ActionApprovalGuard | None = None
        self.statuses: dict[str, Status] = {}
        self.parent_of: dict[str, str | None] = {}
        self.names: dict[str, str] = {}
        self.metadata: dict[str, dict[str, Any]] = {}
        self.pending_counts: dict[str, int] = {}
        self.errors: dict[str, str] = {}
        self.recovery_counts: dict[str, int] = {}
        self.idle_resume_counts: dict[str, int] = {}
        self.wait_kinds: dict[str, WaitKind] = {}
        self.runtimes: dict[str, AgentRuntime] = {}
        # Latest tool call per agent, kept in memory only: (tool, started, ended).
        # ``ended`` is None while the call runs, so a parent can tell a child busy
        # in a long command from one that is stuck.
        self.tool_activity: dict[str, tuple[str, float, float | None]] = {}
        self._parent_notified: set[str] = set()
        self._lock = asyncio.Lock()
        self._snapshot_path: Path | None = None
        self.is_shutting_down = False
        self.root_finish_tool = "finish_scan"
        self._budget_stopped = False
        self._reserve_stopped = False
        self._budget_paused = False
        self._operator_paused = False
        # The operator's own pause, which ending a provider pause must not lift.
        self._operator_hold = False
        self._resume_epoch = 0
        self._tools_waiting: Counter[str] = Counter()
        self._pause_reason: str | None = None
        self._pause_detail: str | None = None
        self._budget_policy: BudgetPolicy = "stop"
        self._extend_budget: Callable[[], None] | None = None
        self._set_budget_limit: Callable[[float | None], None] | None = None

    def set_snapshot_path(self, path: Path) -> None:
        self._snapshot_path = path

    def mark_shutting_down(self) -> None:
        self.is_shutting_down = True
        if self.action_approvals is not None:
            self.action_approvals.block_pending()

    @property
    def budget_stopped(self) -> bool:
        return self._budget_stopped

    async def trigger_budget_stop(self) -> None:
        """Signal a scan-wide budget stop and wake every parked agent so it exits."""
        async with self._lock:
            self._budget_stopped = True
            for runtime in self.runtimes.values():
                runtime.wake.set()

    @property
    def reserve_stopped(self) -> bool:
        return self._reserve_stopped

    @property
    def budget_paused(self) -> bool:
        return self._budget_paused

    @property
    def operator_paused(self) -> bool:
        return self._operator_paused

    @property
    def operator_hold(self) -> bool:
        """The operator paused the scan, whether or not the provider paused it too."""
        return self._operator_hold

    @property
    def pause_reason(self) -> str | None:
        """Why the scan is paused when the LLM provider caused it, else ``None``."""
        return self._pause_reason

    @property
    def pause_detail(self) -> str | None:
        return self._pause_detail

    @property
    def resume_epoch(self) -> int:
        """Bumped by every ``resume_budget``; an agent parks against the value it read."""
        return self._resume_epoch

    @property
    def budget_policy(self) -> BudgetPolicy:
        return self._budget_policy

    def set_budget_policy(self, policy: BudgetPolicy) -> None:
        self._budget_policy = policy

    def set_budget_extender(self, extend: Callable[[], None]) -> None:
        self._extend_budget = extend

    def set_budget_limit_setter(self, setter: Callable[[float | None], None]) -> None:
        self._set_budget_limit = setter

    async def pause_for_budget(self, agent_id: str) -> None:
        async with self._lock:
            self._budget_paused = True
        await self.set_status(agent_id, "budget_paused")

    async def park_for_budget(self, agent_id: str) -> bool:
        """Park ``agent_id`` before an LLM call (pause policy).

        Only a ``running`` agent parks; returns False when it was stopped in the
        meantime, so the stop is not overwritten.
        """
        async with self._lock:
            if self.statuses.get(agent_id) != "running":
                return False
            self._set_status_locked(agent_id, "budget_paused")
        logger.info("agent.status %s=budget_paused", agent_id)
        await self._maybe_snapshot()
        return True

    async def pause_for_provider(
        self, agent_id: str, reason: str, detail: str, *, seen_epoch: int | None = None
    ) -> int:
        """Pause the whole scan because the LLM provider needs a person: no budget or no sign-in.

        ``agent_id`` parks now with its failed call still pending; every other
        agent parks before its next call. Returns the ``resume_epoch`` to wait on.

        ``seen_epoch`` is the epoch from before the failed call. If the scan was
        resumed since, the failure is old news: nothing pauses, and waiting on the
        returned epoch ends at once, so the call simply goes out again.
        """
        async with self._lock:
            if seen_epoch is not None and seen_epoch != self._resume_epoch:
                return seen_epoch
            first = self._pause_reason is None
            self._budget_paused = True
            self._operator_paused = True
            self._pause_reason = reason
            self._pause_detail = detail
            epoch = self._resume_epoch
            if self.statuses.get(agent_id) == "running":
                self._set_status_locked(agent_id, "budget_paused")
        if first:
            logger.warning("scan paused: the LLM provider rejected a call (%s): %s", reason, detail)
        await self._maybe_snapshot()
        return epoch

    async def wait_for_sign_in(self, agent_id: str, reason: SignInLoss, *, seen_epoch: int) -> bool:
        """Pause for a lost sign-in in the middle of a tool; False if the agent has to stop.

        Looks again every moment instead of waiting for the agent's wake-up: with
        parallel tool calls the agent may be parked for something else meanwhile,
        and a resume wakes only agents parked by the pause.
        """
        self._tools_waiting[agent_id] += 1
        try:
            epoch = await self.pause_for_provider(
                agent_id, reason, SIGN_IN_LOST[reason], seen_epoch=seen_epoch
            )
            while True:
                async with self._lock:
                    status = self.statuses.get(agent_id)
                    if self._budget_stopped or status not in ACTIVE_STATUSES:
                        return False
                    if self._resume_epoch != epoch:
                        if status == "budget_paused":
                            self._set_status_locked(agent_id, "running")
                        break
                await asyncio.sleep(_SIGN_IN_POLL_S)
        finally:
            self._tools_waiting[agent_id] -= 1
        await self._maybe_snapshot()
        return True

    async def lift_provider_pause(self) -> list[str]:
        """End the provider pause; agents wake unless the operator paused the scan too."""
        async with self._lock:
            if self._pause_reason is None:
                return []
            self._pause_reason = None
            self._pause_detail = None
            held = self._operator_hold
        if held:
            await self._maybe_snapshot()
            return []
        return await self.resume_budget()

    async def clear_restored_provider_pause(self) -> bool:
        """Starting a restored scan is the resume: parked agents go back to their calls."""
        async with self._lock:
            if self._pause_reason is None:
                return False
            self._pause_reason = None
            self._pause_detail = None
            if not self._operator_hold:
                self._budget_paused = False
                self._operator_paused = False
                for aid, status in self.statuses.items():
                    if status == "budget_paused":
                        self.statuses[aid] = "running"
        await self._maybe_snapshot()
        return True

    async def pause_budget(self) -> None:
        """Operator pause: every agent parks before its next LLM call.

        Agents mid-call or mid-tool finish that step first, so their spend still
        lands; nothing is cancelled.
        """
        async with self._lock:
            self._budget_paused = True
            self._operator_paused = True
            self._operator_hold = True
        logger.info("scan paused by the operator")
        await self._maybe_snapshot()

    async def resume_budget(self, *, max_budget_usd: float | None = None) -> list[str]:
        """Lift the pause and wake every parked agent; returns the woken agent ids.

        With ``max_budget_usd`` the scan's limit is replaced first (``None`` keeps
        the current one). Agents continue with the LLM call they parked on; no
        message is added to any session. An agent that parks again on its next
        call (the new limit is already spent) is not an error.
        """
        if max_budget_usd is not None and self._set_budget_limit is not None:
            self._set_budget_limit(max_budget_usd)
        async with self._lock:
            self._budget_paused = False
            self._operator_paused = False
            self._operator_hold = False
            self._pause_reason = None
            self._pause_detail = None
            self._resume_epoch += 1
            woken = [aid for aid, status in self.statuses.items() if status == "budget_paused"]
            for aid in woken:
                self.runtimes.setdefault(aid, AgentRuntime()).wake.set()
        logger.info("scan resumed; woke %d parked agent(s)", len(woken))
        await self._maybe_snapshot()
        return woken

    async def wait_for_budget_resume(self, agent_id: str, *, parked_epoch: int) -> None:
        """Block until a resume newer than ``parked_epoch``, a scan-wide stop, or
        the agent itself being stopped while parked.

        ``parked_epoch`` is the ``resume_epoch`` the agent read when it decided to
        park, so a resume that lands between that decision and this wait is not
        missed. The switch back to ``running`` happens under the lock, so a stop
        can never be overwritten by it; on return the agent is ``running`` unless
        it was stopped.
        """
        while True:
            async with self._lock:
                runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
                if self._budget_stopped or self.statuses.get(agent_id) != "budget_paused":
                    return
                if self._resume_epoch != parked_epoch:
                    self._set_status_locked(agent_id, "running")
                    break
                wake = runtime.wake
                wake.clear()
            await wake.wait()
        logger.info("agent.status %s=running", agent_id)
        await self._maybe_snapshot()

    async def resume_from_budget_pause(self, *, exclude: str | None = None) -> None:
        """Legacy interactive resume: extend by the original budget and nudge agents."""
        async with self._lock:
            if not self._budget_paused:
                return
            self._budget_paused = False
            paused = [aid for aid, status in self.statuses.items() if status == "budget_paused"]
        if self._extend_budget is not None:
            self._extend_budget()
        for aid in paused:
            await self.set_status(aid, "waiting")
            if aid != exclude:
                await self.send(
                    aid,
                    {
                        "from": "system",
                        "type": "budget_extended",
                        "content": (
                            "[Budget] The user extended the scan budget \u2014 continue your "
                            "current task."
                        ),
                    },
                )

    async def reset_budget_stops(
        self,
        *,
        budget_stopped: bool,
        reserve_stopped: bool,
        budget_paused: bool = False,
    ) -> None:
        async with self._lock:
            self._budget_stopped = budget_stopped
            self._reserve_stopped = reserve_stopped
            if not budget_paused:
                self._budget_paused = self._operator_paused
                for aid, status in self.statuses.items():
                    if status == "budget_paused":
                        self.statuses[aid] = "waiting"
        await self._maybe_snapshot()

    async def claim_reserve_notification(self) -> str | None:
        async with self._lock:
            if self._reserve_stopped:
                return None
            self._reserve_stopped = True
            for runtime in self.runtimes.values():
                runtime.wake.set()
            return next((aid for aid, parent in self.parent_of.items() if parent is None), None)

    async def register(
        self,
        agent_id: str,
        name: str,
        parent_id: str | None,
        *,
        task: str | None = None,
        skills: list[str] | None = None,
        model: str | None = None,
        effort: int | None = None,
    ) -> None:
        """``model`` is the effort model a sub-agent runs on, kept so a resume restores it."""
        async with self._lock:
            self.statuses[agent_id] = "running"
            self.parent_of[agent_id] = parent_id
            self.names[agent_id] = name
            self.pending_counts.setdefault(agent_id, 0)
            self.metadata[agent_id] = {
                "task": task or "",
                "skills": list(skills or []),
                **({"model": model} if model else {}),
                **({"effort": effort} if effort is not None else {}),
            }
            self.runtimes.setdefault(agent_id, AgentRuntime())
        logger.info("agent.register %s (%s) parent=%s", agent_id, name, parent_id or "-")
        await self._maybe_snapshot()

    async def attach_runtime(
        self,
        agent_id: str,
        *,
        model: str | None = None,
        session: Session | None = None,
        task: asyncio.Task[Any] | None = None,
        interrupt_on_message: bool | None = None,
        resumable: bool | None = None,
    ) -> None:
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if model is not None:
                runtime.model = model
            if session is not None:
                runtime.session = session
            if task is not None:
                runtime.task = task
            if interrupt_on_message is not None:
                runtime.interrupt_on_message = interrupt_on_message
            if resumable is not None:
                runtime.resumable = resumable

    async def mark_running(self, agent_id: str) -> None:
        async with self._lock:
            if agent_id in self.statuses:
                self._set_running_locked(agent_id)
        await self._maybe_snapshot()

    async def resume_silent_user_wait(self, agent_id: str) -> bool:
        """Undo a park on the user, unless the agent's state has moved on since.

        Returns False without touching anything when the agent is no longer
        waiting on the user (a stop or a delivered message got there first).
        """
        async with self._lock:
            if self.statuses.get(agent_id) != "waiting" or self.wait_kinds.get(agent_id) != "user":
                return False
            self._set_running_locked(agent_id)
        await self._maybe_snapshot()
        return True

    def _set_running_locked(self, agent_id: str) -> None:
        self.statuses[agent_id] = "running"
        if self.action_approvals is not None:
            self.action_approvals.resume_agent(agent_id)
        self.errors.pop(agent_id, None)
        self.wait_kinds.pop(agent_id, None)
        self.runtimes.setdefault(agent_id, AgentRuntime()).user_wake_required = False
        self._parent_notified.discard(agent_id)

    async def park_waiting(self, agent_id: str, *, wait_kind: WaitKind) -> None:
        """Park an agent, recording what it is waiting on so the driver can time it."""
        async with self._lock:
            if agent_id in self.statuses:
                self.wait_kinds[agent_id] = wait_kind
        await self.set_status(agent_id, "waiting")

    async def wait_kind_of(self, agent_id: str) -> WaitKind | None:
        async with self._lock:
            return self.wait_kinds.get(agent_id)

    async def record_recovery(self, agent_id: str) -> int:
        """Count a turn that ended without a lifecycle tool call; return the new total.

        Persisted so a resumed agent cannot earn a fresh nudge budget on every
        auto-resume and loop forever.
        """
        async with self._lock:
            count = self.recovery_counts.get(agent_id, 0) + 1
            self.recovery_counts[agent_id] = count
        await self._maybe_snapshot()
        return count

    async def reset_recovery(self, agent_id: str) -> None:
        """Clear the nudge budget after real progress (new message or a lifecycle tool)."""
        async with self._lock:
            if self.recovery_counts.pop(agent_id, None) is None:
                return
        await self._maybe_snapshot()

    async def record_idle_resume(self, agent_id: str) -> int:
        """Count an auto-resume that no message triggered; return the new total.

        An agent that parks again after every auto-resume would otherwise burn a
        model turn per timeout for the rest of the scan.
        """
        async with self._lock:
            count = self.idle_resume_counts.get(agent_id, 0) + 1
            self.idle_resume_counts[agent_id] = count
        await self._maybe_snapshot()
        return count

    async def reset_idle_resumes(self, agent_id: str) -> None:
        async with self._lock:
            if self.idle_resume_counts.pop(agent_id, None) is None:
                return
        await self._maybe_snapshot()

    async def set_status(
        self, agent_id: str, status: Status | str, *, error: str | None = None
    ) -> None:
        async with self._lock:
            if agent_id not in self.statuses:
                return
            self._set_status_locked(agent_id, status, error=error)
        logger.info("agent.status %s=%s", agent_id, status)
        await self._maybe_snapshot()

    def _set_status_locked(
        self, agent_id: str, status: Status | str, *, error: str | None = None
    ) -> None:
        self.statuses[agent_id] = status  # type: ignore[assignment]
        if self.action_approvals is not None:
            if status in TERMINAL_STATUSES:
                self.action_approvals.block_pending(agent_id)
            elif status == "running":
                self.action_approvals.resume_agent(agent_id)
        if error is not None:
            self.errors[agent_id] = error
        elif status == "running":
            self.errors.pop(agent_id, None)
        if status == "running":
            # Running again means a fresh stint that owes its parent its own notice.
            self._parent_notified.discard(agent_id)
        runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
        runtime.user_wake_required = status in {"failed", "crashed"}
        runtime.wake.set()

    async def claim_parent_notice(self, agent_id: str) -> bool:
        """Reserve the one notice a child owes its parent when it stops running.

        A completion report and a terminal notice carry the same information, so
        whichever comes first claims the slot and the other is skipped.
        """
        async with self._lock:
            if agent_id in self._parent_notified:
                return False
            self._parent_notified.add(agent_id)
            return True

    def _unreachable_locked(self, agent_id: str) -> bool:
        """True when the agent is terminal and no loop will ever read its mailbox."""
        if self.statuses.get(agent_id) not in TERMINAL_STATUSES:
            return False
        runtime = self.runtimes.get(agent_id)
        return runtime is not None and not runtime.resumable

    async def reachability(self, agent_id: str) -> tuple[bool, Status | None]:
        """Whether a message to ``agent_id`` can still be acted on, plus its status."""
        async with self._lock:
            status = self.statuses.get(agent_id)
            if status is None:
                return False, None
            return not self._unreachable_locked(agent_id), status

    async def send(
        self, target_agent_id: str, message: dict[str, Any], *, interrupt: bool = True
    ) -> bool:
        """Queue a user/peer message in the target's mailbox and wake it.

        Returns False when nothing will ever read the message: the target is
        unknown, or it is terminal and its loop does not park for wake-ups.
        """
        from_user = message.get("from") == "user"
        if (
            from_user
            and self._budget_paused
            and not self._operator_paused
            and self._budget_policy != "pause"
        ):
            await self.resume_from_budget_pause(exclude=target_agent_id)
        # Such a tool goes on once the pause ends, so the message must not cancel it. The
        # status does not tell: an earlier message has already set it to "waiting".
        in_paused_tool = self._tools_waiting[target_agent_id] > 0
        if from_user and self._pause_reason is not None:
            await self.lift_provider_pause()
        async with self._lock:
            if target_agent_id not in self.statuses:
                logger.debug("agent.send dropped unknown target=%s", target_agent_id)
                return False
            if self._unreachable_locked(target_agent_id):
                logger.info(
                    "agent.send dropped: target=%s is %s and cannot be woken",
                    target_agent_id,
                    self.statuses[target_agent_id],
                )
                return False
            runtime = self.runtimes.setdefault(target_agent_id, AgentRuntime())
            runtime.mailbox.append(dict(message))
            self.pending_counts[target_agent_id] = self.pending_counts.get(target_agent_id, 0) + 1
            if from_user:
                runtime.user_wake_required = False
                self.errors.pop(target_agent_id, None)
                self.wait_kinds.pop(target_agent_id, None)
                self.recovery_counts.pop(target_agent_id, None)
                self.idle_resume_counts.pop(target_agent_id, None)
                self._parent_notified.discard(target_agent_id)
                held = self._operator_paused and self.statuses[target_agent_id] == "budget_paused"
                if not held:
                    self.statuses[target_agent_id] = "waiting"
            runtime.wake.set()
            stream = runtime.stream
            interrupt_on_message = runtime.interrupt_on_message
        if stream is not None and interrupt and interrupt_on_message:
            pending_approval = self.action_approvals is not None and any(
                item["agent_id"] == target_agent_id for item in self.action_approvals.pending()
            )
            stream.cancel(mode="after_turn" if pending_approval or in_paused_tool else "immediate")
        await self._maybe_snapshot()
        return True

    async def wait_for_message(self, agent_id: str, *, timeout: float | None = None) -> bool:
        """Wait until a message is ready for ``agent_id``; False on ``timeout``."""
        while True:
            async with self._lock:
                runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
                reserve_exit = self._reserve_stopped and self.parent_of.get(agent_id) is not None
                pending_ready = (
                    self.pending_counts.get(agent_id, 0) > 0 and not runtime.user_wake_required
                )
                if self._budget_stopped or reserve_exit or pending_ready:
                    return True
                wake = runtime.wake
                wake.clear()
            if timeout is None:
                await wake.wait()
            else:
                try:
                    await asyncio.wait_for(wake.wait(), timeout)
                except TimeoutError:
                    return False

    async def consume_pending(
        self,
        agent_id: str,
        *,
        include_items: bool = False,
    ) -> tuple[int, list[Any]]:
        """Drain the agent's mailbox into its own SDK session."""
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            queued = list(runtime.mailbox)
            runtime.mailbox.clear()
            count = max(self.pending_counts.get(agent_id, 0), len(queued))
            self.pending_counts[agent_id] = 0
            session = runtime.session
        if count <= 0:
            return 0, []
        items = [self._message_to_session_item(m) for m in queued]
        if items:
            if session is None:
                logger.warning(
                    "agent %s has no SDK session attached; %d queued messages were not persisted",
                    agent_id,
                    len(items),
                )
            else:
                try:
                    async with session_write_lock(session):
                        await session.add_items(items)
                except Exception:
                    logger.exception(
                        "failed to append %d queued messages to the session of %s",
                        len(items),
                        agent_id,
                    )
        await self._maybe_snapshot()
        if not include_items:
            return count, []
        return count, items

    async def request_stop(self, agent_id: str) -> None:
        async with self._lock:
            if agent_id not in self.statuses:
                return
            self.statuses[agent_id] = "stopped"
            if self.action_approvals is not None:
                self.action_approvals.block_pending(agent_id)
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            runtime.wake.set()
            stream = runtime.stream
        if stream is not None:
            stream.cancel(mode="after_turn")
        await self._maybe_snapshot()

    async def cancel_descendants(self, agent_id: str) -> None:
        tasks = []
        async with self._lock:
            for aid in reversed(self._subtree_order_locked(agent_id)):
                task = self.runtimes.get(aid, AgentRuntime()).task
                if task is not None and not task.done():
                    tasks.append(task)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def cancel_descendants_graceful(self, agent_id: str) -> list[str]:
        """Stop a subtree leaves-first and report which agents were stopped."""
        async with self._lock:
            order = self._subtree_order_locked(agent_id)
        stopped = list(reversed(order))
        for aid in stopped:
            await self.request_stop(aid)
        await self._maybe_snapshot()
        return stopped

    async def attach_stream(
        self,
        agent_id: str,
        stream: Any,
    ) -> None:
        async with self._lock:
            self.runtimes.setdefault(agent_id, AgentRuntime()).stream = stream

    async def detach_stream(
        self,
        agent_id: str,
        stream: Any,
    ) -> None:
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if runtime.stream is stream:
                runtime.stream = None

    def note_tool_start(self, agent_id: str, tool: str) -> None:
        self.tool_activity[agent_id] = (tool, time.monotonic(), None)

    def note_tool_end(self, agent_id: str, tool: str) -> None:
        current = self.tool_activity.get(agent_id)
        started = current[1] if current and current[0] == tool else time.monotonic()
        self.tool_activity[agent_id] = (tool, started, time.monotonic())

    def describe_activity(self, agent_id: str) -> str:
        """What the agent is doing now, e.g. ``running exec_command for 6m12s``."""
        current = self.tool_activity.get(agent_id)
        if current is None:
            return "no tool call yet"
        tool, started, ended = current
        now = time.monotonic()
        if ended is None:
            return f"running {tool} for {_duration(now - started)}"
        return f"last tool {tool} ended {_duration(now - ended)} ago"

    async def unsettled_agents_except(self, agent_id: str) -> list[dict[str, Any]]:
        """Agents still working: active ones, and stopped ones whose turn still runs.

        ``request_stop`` marks an agent stopped at once but lets its current turn
        finish, so a stopped agent can still record coverage and send its
        completion report. Finishing the scan before that lands loses its work.
        """
        async with self._lock:
            unsettled = []
            for aid, status in self.statuses.items():
                if aid == agent_id:
                    continue
                stream = self.runtimes.get(aid, AgentRuntime()).stream
                if status in ACTIVE_STATUSES or (status == "stopped" and stream is not None):
                    unsettled.append(
                        {
                            "agent_id": aid,
                            "name": self.names.get(aid, aid),
                            "status": "stopping" if status == "stopped" else status,
                            "parent_id": self.parent_of.get(aid),
                            "activity": self.describe_activity(aid),
                        }
                    )
            return unsettled

    async def active_agents_except(self, agent_id: str) -> list[dict[str, Any]]:
        async with self._lock:
            return [
                {
                    "agent_id": aid,
                    "name": self.names.get(aid, aid),
                    "status": status,
                    "parent_id": self.parent_of.get(aid),
                }
                for aid, status in self.statuses.items()
                if aid != agent_id and status in ACTIVE_STATUSES
            ]

    async def graph_snapshot(
        self,
    ) -> tuple[dict[str, str | None], dict[str, Status], dict[str, str], dict[str, str]]:
        async with self._lock:
            return (
                dict(self.parent_of),
                dict(self.statuses),
                dict(self.names),
                dict(self.errors),
            )

    def _message_to_session_item(self, message: dict[str, Any]) -> TResponseInputItem:
        sender = str(message.get("from", "unknown"))
        content = str(message.get("content", ""))
        if sender == "user":
            return cast("TResponseInputItem", {"role": "user", "content": content})
        sender_name = self.names.get(sender, sender)
        msg_type = message.get("type", "information")
        priority = message.get("priority", "normal")
        return cast(
            "TResponseInputItem",
            {
                "role": "user",
                "content": (
                    f"[Message from {sender_name} ({sender}) | type={msg_type} "
                    f"| priority={priority}]\n{content}"
                ),
            },
        )

    def _subtree_order_locked(self, agent_id: str) -> list[str]:
        queue = [agent_id]
        order: list[str] = []
        while queue:
            aid = queue.pop()
            order.append(aid)
            queue.extend(child for child, parent in self.parent_of.items() if parent == aid)
        return order

    async def snapshot(self) -> dict[str, Any]:
        async with self._lock:
            return {
                "statuses": dict(self.statuses),
                "parent_of": dict(self.parent_of),
                "names": dict(self.names),
                "metadata": {aid: dict(md) for aid, md in self.metadata.items()},
                "pending_counts": dict(self.pending_counts),
                "recovery_counts": dict(self.recovery_counts),
                "idle_resume_counts": dict(self.idle_resume_counts),
                "wait_kinds": dict(self.wait_kinds),
                "mailboxes": {
                    aid: [dict(m) for m in runtime.mailbox]
                    for aid, runtime in self.runtimes.items()
                    if runtime.mailbox
                },
                "errors": dict(self.errors),
                "budget_stopped": self._budget_stopped,
                "reserve_stopped": self._reserve_stopped,
                "budget_paused": self._budget_paused,
                "operator_paused": self._operator_paused,
                "operator_hold": self._operator_hold,
                "pause_reason": self._pause_reason,
                "pause_detail": self._pause_detail,
            }

    async def restore(self, snap: dict[str, Any]) -> None:
        async with self._lock:
            self.statuses = dict(snap.get("statuses", {}))
            self.parent_of = dict(snap.get("parent_of", {}))
            self.names = dict(snap.get("names", {}))
            self.metadata = {aid: dict(md) for aid, md in snap.get("metadata", {}).items()}
            self.pending_counts = dict(snap.get("pending_counts", {}))
            self.errors = dict(snap.get("errors", {}))
            self.recovery_counts = dict(snap.get("recovery_counts", {}))
            self.idle_resume_counts = dict(snap.get("idle_resume_counts", {}))
            self.wait_kinds = dict(snap.get("wait_kinds", {}))
            mailboxes = snap.get("mailboxes", {})
            if isinstance(mailboxes, dict):
                for aid, msgs in mailboxes.items():
                    if isinstance(msgs, list):
                        runtime = self.runtimes.setdefault(aid, AgentRuntime())
                        runtime.mailbox = [dict(m) for m in msgs if isinstance(m, dict)]
            self._budget_stopped = bool(snap.get("budget_stopped", False))
            self._reserve_stopped = bool(snap.get("reserve_stopped", False))
            self._budget_paused = bool(snap.get("budget_paused", False))
            self._operator_paused = bool(snap.get("operator_paused", False))
            reason = snap.get("pause_reason")
            self._pause_reason = reason if isinstance(reason, str) else None
            detail = snap.get("pause_detail")
            self._pause_detail = detail if isinstance(detail, str) else None
            self._operator_hold = bool(
                snap.get("operator_hold", self._operator_paused and self._pause_reason is None)
            )
            for aid in self.statuses:
                self.runtimes.setdefault(aid, AgentRuntime())

    async def _maybe_snapshot(self) -> None:
        path = self._snapshot_path
        if path is None:
            return
        try:
            data = await self.snapshot()
            payload = json.dumps(data, ensure_ascii=False, default=str)
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(path.parent),
                prefix=f".{path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp.write(payload)
                tmp_path = Path(tmp.name)
            tmp_path.replace(path)
        except Exception:
            logger.exception("coordinator snapshot to %s failed", path)


def coordinator_from_context(ctx: dict[str, Any]) -> AgentCoordinator | None:
    coordinator = ctx.get("coordinator")
    return coordinator if isinstance(coordinator, AgentCoordinator) else None
