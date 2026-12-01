"""Usage, cost, budgets and turn warnings for the Claude Code engine (design §4.4).

:class:`UsageMeter` replaces ``ReportUsageHooks`` for this engine. The SDK runner
calls the hooks around every model call; Claude Code runs its own loop, so the engine
calls the meter at the equivalent moments instead:

* before the cycle's first model call (``pause_error`` / ``next_call_notices``), and
  before each later call via the tool bridge (pause gate, notices on the last result);
* on every assistant message (``AgentUsage.record_assistant``), the ``on_llm_end``
  equivalent: usage, cost estimate, then the stop-policy budget check;
* on every ``result`` (``AgentUsage.reconcile``): the exact cumulative
  ``total_cost_usd`` replaces the estimates, and the context window is recorded.

The warning texts, bands and stop rules are the shared functions in
:mod:`strix.core.hooks`, so both engines behave the same.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from agents.usage import Usage
from openai.types.responses.response_usage import InputTokensDetails, OutputTokensDetails

from strix.core.hooks import (
    budget_stop_error,
    budget_warning,
    pause_error,
    soft_turn_limit_notice,
    turn_warning,
)
from strix.llm.context_budget import record_context_window
from strix.report.state import get_global_report_state
from strix.report.usage import estimate_usage_cost


if TYPE_CHECKING:
    from strix.core.agents import BudgetPolicy
    from strix.core.hooks import BudgetPausedError
    from strix.llm.claude_code.protocol import ResultMessage


logger = logging.getLogger(__name__)

__all__ = ["AgentUsage", "UsageMeter", "usage_from_anthropic"]

# Anthropic list-price ratios between token kinds, relative to uncached input. Used
# only to spread an observed ``costUSD`` over the token kinds when calibrating a rate
# for a model LiteLLM cannot price (design R9).
_WEIGHT_INPUT = 1.0
_WEIGHT_CACHE_WRITE = 2.0  # 1 h TTL writes (CLAUDE_CODE_PROMPT_CACHE_TTL=1h)
_WEIGHT_CACHE_READ = 0.1
_WEIGHT_OUTPUT = 5.0


def _num(data: dict[str, Any], *keys: str) -> int:
    for key in keys:
        value = data.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return max(0, value)
    return 0


def _reasoning_tokens(usage: dict[str, Any]) -> int:
    details = usage.get("output_tokens_details")
    if isinstance(details, dict):
        value = _num(details, "thinking_tokens", "reasoning_tokens")
        if value:
            return value
    return _num(usage, "thinking_tokens", "reasoning_tokens")


@dataclass(frozen=True)
class _Tokens:
    """Anthropic usage, split by kind."""

    input: int = 0
    cache_write: int = 0
    cache_read: int = 0
    output: int = 0
    reasoning: int = 0

    @classmethod
    def of(cls, usage: dict[str, Any]) -> _Tokens:
        return cls(
            input=_num(usage, "input_tokens", "inputTokens"),
            cache_write=_num(usage, "cache_creation_input_tokens", "cacheCreationInputTokens"),
            cache_read=_num(usage, "cache_read_input_tokens", "cacheReadInputTokens"),
            output=_num(usage, "output_tokens", "outputTokens"),
            reasoning=_reasoning_tokens(usage),
        )

    def minus(self, other: _Tokens) -> _Tokens:
        return _Tokens(
            input=max(0, self.input - other.input),
            cache_write=max(0, self.cache_write - other.cache_write),
            cache_read=max(0, self.cache_read - other.cache_read),
            output=max(0, self.output - other.output),
            reasoning=max(0, self.reasoning - other.reasoning),
        )

    def max(self, other: _Tokens) -> _Tokens:
        return _Tokens(
            input=max(self.input, other.input),
            cache_write=max(self.cache_write, other.cache_write),
            cache_read=max(self.cache_read, other.cache_read),
            output=max(self.output, other.output),
            reasoning=max(self.reasoning, other.reasoning),
        )

    @property
    def empty(self) -> bool:
        return not (
            self.input or self.cache_write or self.cache_read or self.output or self.reasoning
        )

    @property
    def weighted(self) -> float:
        return (
            self.input * _WEIGHT_INPUT
            + self.cache_write * _WEIGHT_CACHE_WRITE
            + self.cache_read * _WEIGHT_CACHE_READ
            + self.output * _WEIGHT_OUTPUT
        )


def _to_usage(tokens: _Tokens, *, requests: int, reasoning_tokens: int | None = None) -> Usage:
    input_tokens = tokens.input + tokens.cache_write + tokens.cache_read
    reasoning = tokens.reasoning if reasoning_tokens is None else reasoning_tokens
    return Usage(
        requests=requests,
        input_tokens=input_tokens,
        output_tokens=tokens.output,
        total_tokens=input_tokens + tokens.output,
        input_tokens_details=InputTokensDetails(
            cached_tokens=tokens.cache_read, cache_write_tokens=tokens.cache_write
        ),
        output_tokens_details=OutputTokensDetails(reasoning_tokens=reasoning),
    )


def usage_from_anthropic(usage: dict[str, Any], *, requests: int = 1) -> Usage:
    """An Anthropic ``usage`` block as SDK ``Usage`` (input includes cache reads/writes)."""
    return _to_usage(_Tokens.of(usage), requests=requests)


class UsageMeter:
    """Scan-wide budget and turn policy for every Claude Code agent (one per scan)."""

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
        if max_budget_usd is not None and max_budget_usd <= 0:
            raise ValueError("max_budget_usd must be a finite number greater than 0")
        if max_turns is not None and max_turns <= 0:
            raise ValueError("max_turns must be a positive integer")
        if budget_policy not in ("stop", "pause"):
            raise ValueError(f"unknown budget_policy: {budget_policy!r}")
        self.model = model
        self._max_budget_usd = max_budget_usd
        self._budget_increment = max_budget_usd
        self.max_turns = max_turns
        self.interactive = interactive
        self.budget_policy: BudgetPolicy = budget_policy
        self.record_tool_timings = record_tool_timings
        # $ per weighted token, calibrated from ``result.modelUsage`` per model id.
        self._calibrated_rates: dict[str, float] = {}
        self._windows_recorded: set[str] = set()

    # -- budget limit (coordinator setters, as on ReportUsageHooks) ----------------------

    @property
    def max_budget_usd(self) -> float | None:
        return self._max_budget_usd

    def set_max_budget_usd(self, max_budget_usd: float | None) -> None:
        if max_budget_usd is not None and max_budget_usd <= 0:
            raise ValueError("max_budget_usd must be a finite number greater than 0")
        self._max_budget_usd = max_budget_usd

    def extend_budget(self) -> None:
        if self._max_budget_usd is None or self._budget_increment is None:
            return
        self._max_budget_usd += self._budget_increment

    # -- before a model call ----------------------------------------------------------

    def pause_error(self, context: dict[str, Any]) -> BudgetPausedError | None:
        """``on_llm_start``'s park check: operator pause, or the pause policy at its limit."""
        return pause_error(
            context, max_budget_usd=self._max_budget_usd, budget_policy=self.budget_policy
        )

    def next_call_notices(self, context: dict[str, Any], *, turns_used: int) -> list[str]:
        """``on_llm_start``'s warnings for the call about to be made as turn ``turns_used``.

        Same texts and order as the SDK path: turn budget, soft turn limit, cost budget.
        """
        try:
            notices = (
                turn_warning(context, turns_used=turns_used, max_turns=self.max_turns),
                soft_turn_limit_notice(context, turns_used=turns_used),
                budget_warning(
                    context,
                    max_budget_usd=self._max_budget_usd,
                    interactive=self.interactive,
                    budget_policy=self.budget_policy,
                ),
            )
        except Exception:
            logger.exception("budget/turn warning injection failed")
            return []
        return [notice for notice in notices if notice is not None]

    # -- after a model call -----------------------------------------------------------

    def stop_error(self, context: dict[str, Any]) -> RuntimeError | None:
        """``on_llm_end``'s stop-policy check against the scan's live cost."""
        report_state = get_global_report_state()
        if report_state is None:
            return None
        return budget_stop_error(
            context,
            cost=report_state.get_total_llm_cost(),
            max_budget_usd=self._max_budget_usd,
            interactive=self.interactive,
            budget_policy=self.budget_policy,
        )

    # -- pricing ------------------------------------------------------------------------

    def estimate_cost(self, tokens: _Tokens, usage: Usage, model: str | None) -> float:
        """Per-message estimate: configured prices or LiteLLM, else the calibrated rate."""
        estimate = estimate_usage_cost(usage, model) if model else None
        if estimate:
            return float(estimate)
        rate = self._calibrated_rates.get(model or "")
        return rate * tokens.weighted if rate else 0.0

    def calibrate(self, result: ResultMessage, *, agent_model: str | None = None) -> None:
        """Learn $/token per model from ``modelUsage``, and record its context window."""
        target_model = agent_model or self.model
        for model_id, raw in result.model_usage.items():
            if not isinstance(raw, dict):
                continue
            tokens = _Tokens.of(raw)
            cost = raw.get("costUSD")
            if isinstance(cost, int | float) and cost > 0 and tokens.weighted > 0:
                self._calibrated_rates[model_id] = float(cost) / tokens.weighted
            window = raw.get("contextWindow")
            if isinstance(window, int) and window > 0:
                if model_id not in self._windows_recorded:
                    self._windows_recorded.add(model_id)
                    record_context_window(model_id, window)
                if target_model and target_model not in self._windows_recorded:
                    self._windows_recorded.add(target_model)
                    record_context_window(target_model, window)


@dataclass
class AgentUsage:
    """One agent's usage accounting against its Claude Code session.

    Every ``assistant`` stdout line repeats its API message's usage (P2), so usage is
    keyed by ``message.id``: the first line records the message (``requests=1``), and a
    later line of the same message only records what grew since. ``total_cost_usd`` is
    cumulative per session (P2), so each ``result`` reconciles the estimates recorded
    since the previous one against the reported delta.
    """

    meter: UsageMeter
    agent_id: str
    agent_name: str | None = None
    model: str | None = None
    resolved_model: str | None = None
    _seen: dict[str, _Tokens] = field(default_factory=dict)
    _last_total_cost: float = 0.0
    _estimates_since_result: float = 0.0
    _reasoning_since_result: int = 0
    _output_since_result: int = 0
    _last_estimate: float = 0.0

    @property
    def last_estimate(self) -> float:
        """Estimated cost of the most recent ``record_assistant`` call."""
        return self._last_estimate

    def record_assistant(
        self, message_id: str | None, usage: dict[str, Any] | None, model: str | None
    ) -> bool:
        """Record one assistant line's usage; True when ``message_id`` is a new message."""
        key = message_id or f"anon-{len(self._seen)}"
        tokens = _Tokens.of(usage or {})
        previous = self._seen.get(key)
        is_new = previous is None
        delta = tokens if previous is None else tokens.minus(previous)
        self._seen[key] = tokens if previous is None else previous.max(tokens)
        self._last_estimate = 0.0
        if not is_new and delta.empty:
            return False
        self._reasoning_since_result += delta.reasoning
        self._output_since_result += delta.output
        self._last_estimate = self._record(delta, requests=1 if is_new else 0, model=model)
        return is_new

    def _record(self, tokens: _Tokens, *, requests: int, model: str | None) -> float:
        report_state = get_global_report_state()
        priced_model = self.resolved_model or model or self.model
        usage = _to_usage(tokens, requests=requests)
        estimate = self.meter.estimate_cost(tokens, usage, priced_model)
        if report_state is None:
            return estimate
        try:
            report_state.record_sdk_usage(
                agent_id=self.agent_id,
                agent_name=self.agent_name,
                model=priced_model,
                usage=usage,
            )
        except Exception:
            logger.exception("failed to record Claude Code usage for agent %s", self.agent_id)
            return estimate
        if estimate > 0:
            self._estimates_since_result += estimate
            report_state.record_observed_llm_cost(estimate, agent_id=self.agent_id)
        return estimate

    def reconcile(self, result: ResultMessage) -> None:
        """Replace this session's estimates with the exact cumulative cost and reconcile
        reasoning/thinking tokens reported in ``result.usage`` (§4.4)."""
        self.meter.calibrate(result, agent_model=self.model)
        report_state = get_global_report_state()
        reported_reasoning = _reasoning_tokens(result.usage)
        reasoning_delta = max(0, reported_reasoning - self._reasoning_since_result)
        self._reasoning_since_result = 0
        # Assistant lines carry the usage of ``message_start``, whose output count is
        # a placeholder; the turn's real output total arrives only in ``result.usage``.
        reported_output = _num(result.usage or {}, "output_tokens", "outputTokens")
        output_delta = max(0, reported_output - self._output_since_result)
        self._output_since_result = 0
        if (reasoning_delta > 0 or output_delta > 0) and report_state is not None:
            correction = _to_usage(
                _Tokens(output=output_delta, reasoning=reasoning_delta), requests=0
            )
            with_model = self.resolved_model or self.model or self.meter.model
            try:
                report_state.record_sdk_usage(
                    agent_id=self.agent_id,
                    agent_name=self.agent_name,
                    model=with_model,
                    usage=correction,
                )
            except Exception:
                logger.exception(
                    "failed to record Claude Code reasoning-token correction for agent %s",
                    self.agent_id,
                )

        total = result.total_cost_usd
        if total is None:
            return
        delta = total - self._last_total_cost - self._estimates_since_result
        self._last_total_cost = total
        self._estimates_since_result = 0.0
        if report_state is not None and abs(delta) > 1e-12:
            report_state.adjust_observed_llm_cost(delta, agent_id=self.agent_id)

    def new_session(self) -> None:
        """A new CLI session starts its ``total_cost_usd`` at zero (respawn, WP5/WP7)."""
        self._last_total_cost = 0.0
        self._estimates_since_result = 0.0
        self._reasoning_since_result = 0
        self._output_since_result = 0
