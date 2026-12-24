"""SDK run hooks used by Strix orchestration."""

from __future__ import annotations

import logging
import math
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

from agents.lifecycle import RunHooks

from strix.core.agents import BudgetPolicy, coordinator_from_context
from strix.report.state import get_global_report_state, record_tool_call


if TYPE_CHECKING:
    from agents import RunContextWrapper
    from agents.agent import Agent
    from agents.items import ModelResponse, TResponseInputItem
    from agents.tool import Tool


logger = logging.getLogger(__name__)


LLM_TURN_KEY = "llm_turn"
# ``run_strix_scan(subagent_turn_limits=...)``, and the limit it gives one sub-agent.
SUBAGENT_TURN_LIMITS_KEY = "subagent_turn_limits"
TURN_LIMIT_KEY = "turn_limit"
# The effort model a sub-agent runs on.
LLM_MODEL_KEY = "llm_model"
# A sub-agent's finish tool when it is not agent_finish, set on the context it is spawned with.
FINISH_TOOL_KEY = "finish_tool"
_TURN_LIMIT_WARN_BEFORE = 10
_TURN_LIMIT_REPEAT = 5

# ``BudgetPolicy`` decides what happens when the accumulated LLM cost reaches
# ``max_budget_usd``.
#
# ``stop``: the agents are warned as the limit approaches, sub-agents are cut at
# a reserve so the root can write its report, and the scan ends at the limit.
#
# ``pause``: the agents are never told a limit exists. Every agent parks right
# before its next LLM call once the limit is reached (or an operator pauses the
# scan), keeping its session, context and sandbox alive, and continues with that
# same call when the operator raises the limit or resumes.
__all__ = [
    "FINISH_TOOL_KEY",
    "LLM_MODEL_KEY",
    "LLM_TURN_KEY",
    "SUBAGENT_TURN_LIMITS_KEY",
    "TURN_LIMIT_KEY",
    "BudgetExceededError",
    "BudgetPausedError",
    "BudgetPolicy",
    "ReportUsageHooks",
    "SubagentBudgetReservedError",
    "recomputed_budget_flags",
]

_STAGE_LABELS: tuple[str, ...] = ("NOTICE", "URGENT", "CRITICAL")
# A notice is shown once per band and then stays where it was shown (see
# ``_pin_notice``), so the bands past 95% are what give the last turns before a hard
# stop a fresh notice each, without one being rewritten on every call. Stages past the
# third reuse the CRITICAL label and directive.
_TURN_WARN_BANDS: tuple[float, ...] = (0.70, 0.85, 0.95, 0.97, 0.99)
_ROOT_BUDGET_WARN_BANDS: tuple[float, ...] = (0.70, 0.85, 0.95, 0.97, 0.99)
# Sub-agents are stopped at the 90% reserve, so they have no later bands.
_SUBAGENT_BUDGET_WARN_BANDS: tuple[float, ...] = (0.75, 0.80, 0.85)
_SUBAGENT_BUDGET_RESERVE = 0.90

# Per-agent notice state kept in ``context.context``: the event keys already announced,
# and each announced notice with the input position it was first shown at and the item
# that preceded it there (None at position 0).
_SHOWN_NOTICES_KEY = "_strix_shown_notices"
_PINNED_NOTICES_KEY = "_strix_pinned_notices"
# The agent the two entries above belong to. A sub-agent's context starts as a shallow
# copy of its parent's, so without this it would share (and replay) the parent's notices.
_NOTICE_OWNER_KEY = "_strix_notice_owner"


class BudgetExceededError(RuntimeError):
    """Raised when the accumulated LLM cost reaches the configured budget."""


class SubagentBudgetReservedError(RuntimeError):
    """Raised to stop a single sub-agent once the reserve threshold is crossed."""


class BudgetPausedError(RuntimeError):
    """Raised to park one agent until the scan budget is raised or the pause lifted.

    ``resume_epoch`` is the coordinator's ``resume_epoch`` at the moment the agent
    decided to park; the agent waits for a resume newer than that.
    """

    def __init__(
        self, message: str, *, resume_epoch: int = 0, operator_pause: bool = False
    ) -> None:
        super().__init__(message)
        self.resume_epoch = resume_epoch
        self.operator_pause = operator_pause


def _validate_budget(max_budget_usd: float | None) -> None:
    if max_budget_usd is not None and (not math.isfinite(max_budget_usd) or max_budget_usd <= 0):
        raise ValueError("max_budget_usd must be a finite number greater than 0")


def recomputed_budget_flags(
    cost: float,
    max_budget_usd: float | None,
    *,
    interactive: bool,
    budget_policy: BudgetPolicy = "stop",
) -> tuple[bool, bool]:
    """Return the (budget_stopped, reserve_stopped) flags a resumed scan should carry."""
    if max_budget_usd is None:
        return False, False
    if interactive or budget_policy == "pause":
        return False, False
    budget_stopped = cost >= max_budget_usd
    reserve_stopped = cost >= max_budget_usd * _SUBAGENT_BUDGET_RESERVE
    return budget_stopped, reserve_stopped


def _crossed_stage(fraction: float, bands: tuple[float, ...]) -> int | None:
    crossed: int | None = None
    for index, band in enumerate(bands):
        if fraction >= band:
            crossed = index
    return crossed


_ROOT_DIRECTIVES: tuple[str, ...] = (
    (
        "As the root agent, begin planning your wind-down of the whole scan: avoid "
        "starting large new lines of investigation, and keep your required objectives on "
        "track so you can call {finish_tool} comfortably before the limit."
    ),
    (
        "As the root agent, prioritize wrapping up the whole scan now: stop opening new "
        "lines of investigation, close out only what is essential, and move toward calling "
        "{finish_tool} to compile and deliver the final report."
    ),
    (
        "As the root agent, STOP all other work on the whole scan and finish immediately: "
        "secure your findings and call {finish_tool} now — anything left unfinished when the "
        "limit is hit is discarded."
    ),
)
_SUBAGENT_DIRECTIVES: tuple[str, ...] = (
    (
        "As a sub-agent, begin planning your wind-down: avoid starting large new subtasks, "
        "and if you are close to a confirmed, validated vulnerability, drive it to a result "
        "you can report."
    ),
    (
        "As a sub-agent, prioritize wrapping up your task now: report any confirmed, "
        "validated vulnerability, finish work that is nearly done rather than starting "
        "anything new, and prepare to call {finish_tool}."
    ),
    (
        "As a sub-agent, STOP all other work and finish immediately: report any confirmed "
        "vulnerability right now and call {finish_tool} to hand your results back to your "
        "parent before you are cut off."
    ),
)


def subagent_finish_tool(context: dict[str, Any]) -> str:
    return str(context.get(FINISH_TOOL_KEY) or "agent_finish")


def finish_tool_name(context: dict[str, Any]) -> str:
    """The tool that ends this agent's run."""
    if context.get("parent_id") is not None:
        return subagent_finish_tool(context)
    coordinator = coordinator_from_context(context)
    return coordinator.root_finish_tool if coordinator is not None else "finish_scan"


def _wrapup_directive(context: RunContextWrapper[dict[str, Any]], stage: int) -> str:
    is_root = context.context.get("parent_id") is None
    directives = _ROOT_DIRECTIVES if is_root else _SUBAGENT_DIRECTIVES
    # Bands past the last directive repeat it (the CRITICAL "STOP" one).
    directive = directives[min(stage, len(directives) - 1)]
    return directive.format(finish_tool=finish_tool_name(context.context))


def _urgency(stage: int) -> str:
    # Bands past the last label stay CRITICAL.
    return _STAGE_LABELS[min(stage, len(_STAGE_LABELS) - 1)]


# (position, notice, the item before it when it was pinned)
type _PinnedNotice = tuple[int, "TResponseInputItem", "TResponseInputItem | None"]


def _notice_state(
    context: RunContextWrapper[dict[str, Any]],
) -> tuple[dict[str, Any], set[str], list[_PinnedNotice]] | None:
    """This agent's notice state: (context dict, shown keys, pinned notices).

    Returns ``None`` when the run context is not a dict, in which case there is nowhere
    to remember what was shown.
    """
    state: object = getattr(context, "context", None)
    if not isinstance(state, dict):
        return None
    ctx = cast("dict[str, Any]", state)
    owner = ctx.get("agent_id")
    shown: object = ctx.get(_SHOWN_NOTICES_KEY)
    pinned: object = ctx.get(_PINNED_NOTICES_KEY)
    if (
        ctx.get(_NOTICE_OWNER_KEY, owner) != owner
        or not isinstance(shown, set)
        or not isinstance(pinned, list)
    ):
        shown = set[str]()
        pinned = list["_PinnedNotice"]()
        ctx[_SHOWN_NOTICES_KEY] = shown
        ctx[_PINNED_NOTICES_KEY] = pinned
    ctx[_NOTICE_OWNER_KEY] = owner
    return (
        ctx,
        cast("set[str]", shown),
        cast("list[_PinnedNotice]", pinned),
    )


def _pin_notice(
    context: RunContextWrapper[dict[str, Any]],
    input_items: list[TResponseInputItem],
    key: str,
    content: str,
) -> bool:
    """Show the notice for ``key`` once, and remember where; False if already shown.

    ``input_items`` is rebuilt from the session on every model call and what a hook
    appends to it is not persisted. Appending a notice on every call once a band is
    crossed therefore changes the end of the input each turn: request N is never a
    prefix of request N+1, and provider prompt caching (which only matches
    byte-identical prefixes) stops extending for the rest of the run. A notice is
    instead appended once per event and its position recorded, so
    ``_replay_pinned_notices`` can put it back in the same place on later calls and
    the input only ever grows at the end.
    """
    item: TResponseInputItem = {"role": "user", "content": content}
    state = _notice_state(context)
    if state is None:
        input_items.append(item)
        return True
    _, shown, pinned = state
    if key in shown:
        return False
    shown.add(key)
    pinned.append((len(input_items), item, input_items[-1] if input_items else None))
    input_items.append(item)
    return True


def _replay_pinned_notices(
    context: RunContextWrapper[dict[str, Any]],
    input_items: list[TResponseInputItem],
) -> None:
    """Reinsert every notice shown so far at the position it was first shown at.

    This keeps each request a byte-identical prefix of the next, which is what prompt
    caching needs (see ``_pin_notice``).

    A recorded position only means something while the history before it is the one the
    notice was pinned into. Compaction rewrites that history, and a compacted history can
    still be longer than every recorded position, so length alone does not show it. Each
    pin therefore also remembers the item it followed: if the position is out of range,
    or the item before it is no longer that one, the history was rewritten. The pins and
    the shown keys are then dropped and the current band is announced again, once, at the
    end, rather than an old notice landing in the middle of unrelated history.
    """
    state = _notice_state(context)
    if state is None:
        return
    _, shown, pinned = state
    replayed = list(input_items)
    for position, item, anchor in pinned:
        # Earlier pins are already back in ``replayed``, so positions line up.
        in_place = position <= len(replayed) and (position == 0 or replayed[position - 1] == anchor)
        if not in_place:
            shown.clear()
            pinned.clear()
            return
        replayed.insert(position, item)
    input_items[:] = replayed


class ReportUsageHooks(RunHooks[dict[str, Any]]):
    """Persist SDK-native usage and warn/stop as turn and cost budgets are consumed."""

    def __init__(
        self,
        *,
        model: str,
        max_budget_usd: float | None = None,
        max_turns: int | None = None,
        interactive: bool = False,
        budget_policy: BudgetPolicy = "stop",
        record_tool_timings: bool = False,
    ) -> None:
        _validate_budget(max_budget_usd)
        if max_turns is not None and max_turns <= 0:
            raise ValueError("max_turns must be a positive integer")
        if budget_policy not in ("stop", "pause"):
            raise ValueError(f"unknown budget_policy: {budget_policy!r}")
        self._model = model
        self._max_budget_usd = max_budget_usd
        self._budget_increment = max_budget_usd
        self._max_turns = max_turns
        self._interactive = interactive
        self._budget_policy: BudgetPolicy = budget_policy
        self._record_tool_timings = record_tool_timings
        self._tool_starts: dict[str, tuple[datetime, float]] = {}

    @property
    def max_budget_usd(self) -> float | None:
        return self._max_budget_usd

    @property
    def budget_policy(self) -> BudgetPolicy:
        return self._budget_policy

    def set_max_budget_usd(self, max_budget_usd: float | None) -> None:
        """Replace the scan's cost limit; ``None`` removes it."""
        _validate_budget(max_budget_usd)
        self._max_budget_usd = max_budget_usd

    def extend_budget(self) -> None:
        if self._max_budget_usd is None or self._budget_increment is None:
            return
        self._max_budget_usd += self._budget_increment

    async def on_llm_start(
        self,
        context: RunContextWrapper[dict[str, Any]],
        agent: Agent[dict[str, Any]],  # noqa: ARG002
        system_prompt: str | None,  # noqa: ARG002
        input_items: list[TResponseInputItem],
    ) -> None:
        self._pause_if_operator_paused(context)
        if self._budget_policy == "pause":
            self._pause_if_limited(context)
        context.context[LLM_TURN_KEY] = int(context.context.get(LLM_TURN_KEY, 0)) + 1
        try:
            _replay_pinned_notices(context, input_items)
            self._maybe_warn_turns(context, input_items)
            self._maybe_warn_soft_turn_limit(context, input_items)
            self._maybe_warn_budget(context, input_items)
        except Exception:
            logger.exception("budget/turn warning injection failed")

    def _pause_if_operator_paused(self, context: RunContextWrapper[dict[str, Any]]) -> None:
        coordinator = coordinator_from_context(context.context)
        if coordinator is not None and coordinator.operator_paused:
            raise BudgetPausedError(
                "scan paused; waiting for the operator to resume",
                resume_epoch=coordinator.resume_epoch,
                operator_pause=True,
            )

    def _pause_if_limited(self, context: RunContextWrapper[dict[str, Any]]) -> None:
        """Park the agent before a paid call when the scan is at its limit or paused.

        Only calls that have already returned are counted, so calls in flight on
        other agents still land and are paid for: ``spent`` may end up above the
        limit, which is expected and never an error under this policy.
        """
        coordinator = coordinator_from_context(context.context)
        epoch = coordinator.resume_epoch if coordinator is not None else 0
        if coordinator is not None and coordinator.budget_paused:
            raise BudgetPausedError(
                "scan paused; waiting for the operator to resume", resume_epoch=epoch
            )
        if self._max_budget_usd is None:
            return
        report_state = get_global_report_state()
        if report_state is None:
            return
        cost = report_state.get_total_llm_cost()
        if cost >= self._max_budget_usd:
            raise BudgetPausedError(
                f"Scan budget of ${self._max_budget_usd:.2f} reached (spent ${cost:.4f}); "
                "pausing until the operator raises the limit",
                resume_epoch=epoch,
            )

    def _maybe_warn_turns(
        self,
        context: RunContextWrapper[dict[str, Any]],
        input_items: list[TResponseInputItem],
    ) -> None:
        if not self._max_turns:
            return
        usage = getattr(context, "usage", None)
        requests = getattr(usage, "requests", None)
        if not isinstance(requests, int):
            return
        turns_used = requests + 1
        stage = _crossed_stage(turns_used / self._max_turns, _TURN_WARN_BANDS)
        if stage is None:
            return
        remaining = max(self._max_turns - turns_used, 0)
        pct = round(100 * turns_used / self._max_turns)
        content = (
            f"[{_urgency(stage)}] Turn budget: {turns_used}/{self._max_turns} used ({pct}%). "
            f"About {remaining} turn(s) remain before this agent is force-stopped and any "
            f"in-progress work is discarded. {_wrapup_directive(context, stage)}"
        )
        # Keyed by the limit as well: a raised limit has bands of its own to announce.
        _pin_notice(context, input_items, f"turns:{self._max_turns}:{stage}", content)

    def _maybe_warn_soft_turn_limit(
        self,
        context: RunContextWrapper[dict[str, Any]],
        input_items: list[TResponseInputItem],
    ) -> None:
        """A soft limit, never a stop: warn 10 turns before it, then every few turns past it.

        Each notice is pinned, so it stays in the history after the turn it was shown on.
        """
        limit = context.context.get(TURN_LIMIT_KEY)
        requests = getattr(getattr(context, "usage", None), "requests", None)
        if not isinstance(limit, int) or not isinstance(requests, int):
            return
        turns_used = requests + 1
        finish_tool = subagent_finish_tool(context.context)
        if turns_used == limit - _TURN_LIMIT_WARN_BEFORE:
            content = (
                f"[NOTICE] You have used {turns_used} of your {limit}-turn limit. Start "
                "wrapping up: take only the steps you still need to answer your task, then "
                f"call {finish_tool}. You may go past the limit only while you are still "
                "making real progress."
            )
        elif turns_used >= limit and (turns_used - limit) % _TURN_LIMIT_REPEAT == 0:
            content = (
                f"[NOTICE] You have used {turns_used} turns, past your {limit}-turn limit. "
                f"Call {finish_tool} now with what you have, listing anything unresolved in "
                "open_items, unless your next steps are clearly making progress on your task."
            )
        else:
            return
        if _pin_notice(context, input_items, f"turn_limit:{turns_used}", content):
            logger.info(
                "Turn-limit notice for agent %s: turn %d, limit %d",
                context.context.get("agent_id"),
                turns_used,
                limit,
            )

    def _maybe_warn_budget(
        self,
        context: RunContextWrapper[dict[str, Any]],
        input_items: list[TResponseInputItem],
    ) -> None:
        if self._max_budget_usd is None or self._budget_policy == "pause":
            return
        report_state = get_global_report_state()
        if report_state is None:
            return
        cost = report_state.get_total_llm_cost()
        is_root = context.context.get("parent_id") is None
        if self._interactive:
            bands = _ROOT_BUDGET_WARN_BANDS
        else:
            bands = _ROOT_BUDGET_WARN_BANDS if is_root else _SUBAGENT_BUDGET_WARN_BANDS
        stage = _crossed_stage(cost / self._max_budget_usd, bands)
        if stage is None:
            return
        pct = round(100 * cost / self._max_budget_usd)
        reserve_pct = round(_SUBAGENT_BUDGET_RESERVE * 100)
        if self._interactive:
            content = (
                f"[{_urgency(stage)}] Scan cost budget: ${cost:.2f}/${self._max_budget_usd:.2f} "
                f"spent ({pct}%). This budget is shared across every agent in the scan; when it "
                "is reached all agents are paused until the user chooses to continue. "
                f"{_wrapup_directive(context, stage)}"
            )
        elif is_root:
            content = (
                f"[{_urgency(stage)}] Scan cost budget: ${cost:.2f}/${self._max_budget_usd:.2f} "
                f"spent ({pct}%). This budget is shared across every agent in the scan; when it "
                "is reached the whole scan is stopped immediately, and sub-agents are stopped at "
                f"{reserve_pct}% to reserve the remainder for your final report. "
                f"{_wrapup_directive(context, stage)}"
            )
        else:
            content = (
                f"[{_urgency(stage)}] Scan cost budget: ${cost:.2f}/${self._max_budget_usd:.2f} "
                f"spent ({pct}%). This budget is shared across every agent in the scan; "
                f"sub-agents are stopped at {reserve_pct}% to leave the remainder for the root "
                f"agent's final report. {_wrapup_directive(context, stage)}"
            )
        # Keyed by the limit as well. When the user extends the budget of an interactive
        # run, spend approaches a new limit and its bands have not been announced, though
        # the stage numbers have all been seen. Earlier notices stay where they are.
        _pin_notice(context, input_items, f"budget:{self._max_budget_usd:.2f}:{stage}", content)

    async def on_tool_start(
        self,
        context: RunContextWrapper[dict[str, Any]],
        agent: Agent[dict[str, Any]],  # noqa: ARG002
        tool: Tool,  # noqa: ARG002
    ) -> None:
        call_id = getattr(context, "tool_call_id", None)
        if self._record_tool_timings and isinstance(call_id, str):
            self._tool_starts[call_id] = (datetime.now(UTC), time.monotonic())

    async def on_tool_end(
        self,
        context: RunContextWrapper[dict[str, Any]],
        agent: Agent[dict[str, Any]],  # noqa: ARG002
        tool: Tool,
        result: object,  # noqa: ARG002
    ) -> None:
        call_id = getattr(context, "tool_call_id", None)
        start = self._tool_starts.pop(call_id, None) if isinstance(call_id, str) else None
        if start is None:
            return
        started_at, started = start
        ctx = context.context if isinstance(context.context, dict) else {}
        agent_id = ctx.get("agent_id")
        record_tool_call(
            started_at=started_at,
            agent_id=agent_id if isinstance(agent_id, str) else None,
            tool=tool.name,
            duration_ms=round((time.monotonic() - started) * 1000),
        )

    async def on_llm_end(
        self,
        context: RunContextWrapper[dict[str, Any]],
        agent: Agent[dict[str, Any]],
        response: ModelResponse,
    ) -> None:
        report_state = get_global_report_state()
        if report_state is None:
            return

        ctx = context.context if isinstance(context.context, dict) else {}
        agent_name = getattr(agent, "name", None)
        if not isinstance(agent_name, str):
            agent_name = None
        agent_id = ctx.get("agent_id")
        if not isinstance(agent_id, str) or not agent_id:
            agent_id = agent_name or "unknown"

        try:
            report_state.record_sdk_usage(
                agent_id=agent_id,
                agent_name=agent_name,
                model=ctx.get(LLM_MODEL_KEY) or self._model,
                usage=response.usage,
            )
        except Exception:
            logger.exception("failed to record SDK usage for agent %s", agent_id)

        if self._budget_policy == "pause":
            # The finished call is paid for and its tool calls still run for free;
            # the agent parks before its next call, in ``on_llm_start``.
            return

        if self._max_budget_usd is not None:
            cost = report_state.get_total_llm_cost()
            if cost >= self._max_budget_usd:
                if self._interactive:
                    raise BudgetPausedError(
                        f"Scan budget of ${self._max_budget_usd:.2f} reached "
                        f"(spent ${cost:.4f}); pausing until the user continues"
                    )
                raise BudgetExceededError(
                    f"Token budget of ${self._max_budget_usd:.2f} exceeded (spent ${cost:.4f})"
                )
            is_root = ctx.get("parent_id") is None
            if not self._interactive and not is_root:
                reserve_limit = self._max_budget_usd * _SUBAGENT_BUDGET_RESERVE
                if cost >= reserve_limit:
                    raise SubagentBudgetReservedError(
                        f"Sub-agent budget reserve reached: spent ${cost:.4f} of "
                        f"${self._max_budget_usd:.2f} "
                        f"(>= {round(_SUBAGENT_BUDGET_RESERVE * 100)}% reserve); stopping this "
                        "sub-agent so the root agent can finish the scan."
                    )
