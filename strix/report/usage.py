"""SDK-native LLM usage aggregation for scan reports."""

from __future__ import annotations

import copy
import logging
from typing import Any, cast

from agents.usage import Usage, deserialize_usage, serialize_usage
from pydantic import BaseModel, TypeAdapter, ValidationError

from strix.config import codex
from strix.config.loader import load_settings
from strix.report.pricing import resolve_litellm_model


logger = logging.getLogger(__name__)

Prices = tuple[float | None, float | None, float | None, float | None]


def _configured_prices() -> tuple[str | None, Prices | None]:
    llm = load_settings().llm
    prices = (
        llm.input_cost_per_mtok,
        llm.output_cost_per_mtok,
        llm.cached_input_cost_per_mtok,
        llm.cached_input_write_cost_per_mtok,
    )
    if all(price is None for price in prices):
        return None, None
    return (llm.model or "").strip() or None, prices


def _clamped_input_counts(input_tokens: int, details: Any) -> tuple[int, int]:
    """Return cached and cache-write tokens clamped to their own input tokens."""
    cached = min(max(0, _int_or_zero(getattr(details, "cached_tokens", 0))), input_tokens)
    cache_write = min(
        max(0, _int_or_zero(getattr(details, "cache_write_tokens", 0))),
        input_tokens - cached,
    )
    return cached, cache_write


def _details_need_clamp(details: Any, cached: int, cache_write: int) -> bool:
    return cached != getattr(details, "cached_tokens", None) or cache_write != getattr(
        details, "cache_write_tokens", None
    )


def _clamp_usage_input_details(usage: Usage) -> Usage:
    """Clamp cached/cache-write counts to this request's own input tokens.

    Clamping per recorded request stops a later request's ordinary input from
    restoring cache-write tokens an earlier request had to drop.
    """
    input_tokens = max(0, _int_or_zero(getattr(usage, "input_tokens", 0)))
    details = getattr(usage, "input_tokens_details", None)
    cached, cache_write = _clamped_input_counts(input_tokens, details)
    changed = details is not None and _details_need_clamp(details, cached, cache_write)
    if not changed:
        for entry in getattr(usage, "request_usage_entries", None) or []:
            entry_details = getattr(entry, "input_tokens_details", None)
            if entry_details is None:
                continue
            entry_input = max(0, _int_or_zero(getattr(entry, "input_tokens", 0)))
            entry_cached, entry_write = _clamped_input_counts(entry_input, entry_details)
            if _details_need_clamp(entry_details, entry_cached, entry_write):
                changed = True
                break
    if not changed:
        return usage

    clamped = copy.deepcopy(usage)
    if details is not None:
        clamped.input_tokens_details.cached_tokens = cached
        if hasattr(clamped.input_tokens_details, "cache_write_tokens"):
            clamped.input_tokens_details.cache_write_tokens = cache_write
    for entry in clamped.request_usage_entries:
        entry_details = getattr(entry, "input_tokens_details", None)
        if entry_details is None:
            continue
        entry_input = max(0, _int_or_zero(getattr(entry, "input_tokens", 0)))
        entry_cached, entry_write = _clamped_input_counts(entry_input, entry_details)
        entry_details.cached_tokens = entry_cached
        if hasattr(entry_details, "cache_write_tokens"):
            entry_details.cache_write_tokens = entry_write
    return clamped


def _priced_usage_from_reported(usage: Usage) -> Usage:
    """Rebuild the clamped pricing aggregate from a hydrated reported usage.

    Serialized usage keeps each recorded request in request_usage_entries, so
    clamp those per request. Entries may cover only the requests recorded after
    a legacy record without entries was resumed, so clamp the uncovered
    residual aggregate on its own as well.
    """
    entries = list(getattr(usage, "request_usage_entries", None) or [])
    if not entries:
        return copy.deepcopy(_clamp_usage_input_details(usage))

    entry_totals = [0, 0, 0, 0, 0]
    for entry in entries:
        entry_details = getattr(entry, "input_tokens_details", None)
        entry_totals[0] += max(0, _int_or_zero(getattr(entry, "input_tokens", 0)))
        entry_totals[1] += max(0, _int_or_zero(getattr(entry, "output_tokens", 0)))
        entry_totals[2] += max(0, _int_or_zero(getattr(entry, "total_tokens", 0)))
        entry_totals[3] += _int_or_zero(getattr(entry_details, "cached_tokens", 0))
        entry_totals[4] += _int_or_zero(getattr(entry_details, "cache_write_tokens", 0))

    details = getattr(usage, "input_tokens_details", None)
    residual = Usage(
        requests=max(0, _int_or_zero(getattr(usage, "requests", 0)) - len(entries)),
        input_tokens=max(
            0, max(0, _int_or_zero(getattr(usage, "input_tokens", 0))) - entry_totals[0]
        ),
        output_tokens=max(
            0, max(0, _int_or_zero(getattr(usage, "output_tokens", 0))) - entry_totals[1]
        ),
        total_tokens=max(
            0, max(0, _int_or_zero(getattr(usage, "total_tokens", 0))) - entry_totals[2]
        ),
    )
    residual.input_tokens_details.cached_tokens = max(
        0, _int_or_zero(getattr(details, "cached_tokens", 0)) - entry_totals[3]
    )
    if hasattr(residual.input_tokens_details, "cache_write_tokens"):
        residual.input_tokens_details.cache_write_tokens = max(
            0, _int_or_zero(getattr(details, "cache_write_tokens", 0)) - entry_totals[4]
        )

    priced = _clamp_usage_input_details(residual)
    for entry in entries:
        entry_usage = Usage(
            requests=1,
            input_tokens=entry.input_tokens,
            output_tokens=entry.output_tokens,
            total_tokens=entry.total_tokens,
            input_tokens_details=copy.deepcopy(entry.input_tokens_details),
            output_tokens_details=copy.deepcopy(entry.output_tokens_details),
        )
        priced.add(_clamp_usage_input_details(entry_usage))
    return priced


def _configured_usage_cost(usage: Usage, prices: Prices) -> float:
    input_rate, output_rate, cached_rate, cached_write_rate = prices
    input_tokens = max(0, _int_or_zero(getattr(usage, "input_tokens", 0)))
    input_details = getattr(usage, "input_tokens_details", None)
    cached_tokens, cached_write_tokens = _clamped_input_counts(input_tokens, input_details)
    output_tokens = max(0, _int_or_zero(getattr(usage, "output_tokens", 0)))
    # Cached and cache-write tokens are subsets of input_tokens. Clamp both so a
    # provider that reports overlapping counts cannot bill the same tokens twice.
    billable_input = input_tokens - cached_tokens - cached_write_tokens
    cost = (
        billable_input * (input_rate or 0)
        + cached_tokens * (cached_rate if cached_rate is not None else input_rate or 0)
        + cached_write_tokens
        * (cached_write_rate if cached_write_rate is not None else input_rate or 0)
        + output_tokens * (output_rate or 0)
    ) / 1_000_000
    return _round_cost(cost)


class ProviderUsage(BaseModel):
    """Running totals for one upstream provider OpenRouter routed calls to."""

    requests: int = 0
    input_tokens: int = 0
    cached_tokens: int = 0
    cost: float = 0.0
    # Calls that didn't find the agent's whole previous prompt cached, and the
    # previous-prompt tokens they had to pay for again.
    cache_misses: int = 0
    missed_tokens: int = 0


_PROVIDER_USAGE = TypeAdapter(dict[str, ProviderUsage])


class LLMUsageLedger:
    """Aggregate SDK ``Usage`` objects and attach best-effort cost estimates."""

    def __init__(self) -> None:
        self._total_usage = Usage()
        self._agent_usage: dict[str, Usage] = {}
        # Clamped per request; only configured-price calculations read this,
        # while recorded usage keeps the provider-reported counts.
        self._priced_agent_usage: dict[str, Usage] = {}
        self._agent_metadata: dict[str, dict[str, str]] = {}
        self._agent_estimated_cost: dict[str, float] = {}
        self._agent_observed_cost: dict[str, dict[str, float]] = {}
        self._model_observed_cost: dict[str, float] = {}
        self._unattributed_observed_cost = 0.0
        self._has_unattributed_observed_cost = False
        self._hydrated_estimated_cost = 0.0
        # Legacy records know the reported total, but not each request's charge.
        # Keep those accounting periods immutable: a new charge must not replace
        # old spend or assign it to an agent that did not exist at the time.
        self._history: list[LLMUsageLedger] = []
        # Keyed by upstream provider name, e.g. "Z.AI" or "DeepInfra".
        self._providers: dict[str, ProviderUsage] = {}
        # Each agent's last prompt size, which its next call should find cached.
        self._last_input_tokens: dict[str, int] = {}
        # When True, tokens are still tracked but cost stays $0 — the run is on a
        # model subscription, so there is no metered per-token charge to report.
        self.zero_cost = False

    @property
    def _has_observed_cost(self) -> bool:
        return (
            self._has_unattributed_observed_cost
            or bool(self._agent_observed_cost)
            or bool(self._model_observed_cost)
        )

    @property
    def _observed_cost(self) -> float:
        return (
            self._unattributed_observed_cost
            + sum(sum(costs.values()) for costs in self._agent_observed_cost.values())
            + sum(self._model_observed_cost.values())
        )

    def record(
        self,
        *,
        agent_id: str,
        usage: Usage | None,
        agent_name: str | None = None,
        model: str | None = None,
    ) -> bool:
        if usage is None or not _usage_has_activity(usage):
            return False

        normalized_agent_id = str(agent_id or "unknown")
        self._total_usage.add(usage)
        self._agent_usage.setdefault(normalized_agent_id, Usage()).add(usage)
        self._priced_agent_usage.setdefault(normalized_agent_id, Usage()).add(
            _clamp_usage_input_details(usage)
        )

        metadata = self._agent_metadata.setdefault(normalized_agent_id, {})
        if agent_name:
            metadata["agent_name"] = agent_name
        if model:
            if metadata.get("model") not in (None, model):
                self._settle_estimate(normalized_agent_id)
            metadata["model"] = model

        if not self.zero_cost and not codex.subscription_model(model):
            estimated = _estimate_litellm_cost(usage, model)
            if estimated:
                self._agent_estimated_cost[normalized_agent_id] = (
                    self._agent_estimated_cost.get(normalized_agent_id, 0.0) + estimated
                )

        return True

    def _settle_estimate(self, agent_id: str) -> None:
        """Close an agent's estimate before it moves to another model.

        Charges observed for the old model already cover its requests. Otherwise the
        estimate is the only trace of that spend, so it stays in the scan's total.
        """
        if self._observed_agent_cost(agent_id) is not None:
            self._agent_estimated_cost.pop(agent_id, None)
        elif _configured_prices()[1] is None:
            self._hydrated_estimated_cost += self._agent_estimated_cost.pop(agent_id, 0.0)

    def record_observed_cost(
        self,
        cost: float,
        *,
        agent_id: str | None = None,
        model: str | None = None,
    ) -> None:
        if self.zero_cost or codex.subscription_model(model):
            return
        if not (isinstance(cost, int | float) and cost > 0):
            return
        amount = float(cost)
        normalized_agent = (
            agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None
        )
        normalized_model = _normalize_model_key(model)
        if normalized_agent:
            # Keep the model even when the callback precedes SDK usage. A judge
            # called inside a native agent must not replace that agent's estimate.
            costs = self._agent_observed_cost.setdefault(normalized_agent, {})
            key = normalized_model or ""
            costs[key] = costs.get(key, 0.0) + amount
            return
        if normalized_model:
            self._model_observed_cost[normalized_model] = (
                self._model_observed_cost.get(normalized_model, 0.0) + amount
            )
            return
        self._unattributed_observed_cost += amount
        self._has_unattributed_observed_cost = True

    def record_provider(
        self,
        provider: str,
        *,
        agent_id: str | None,
        input_tokens: int,
        cached_tokens: int,
        cost: float,
        cache_block_tokens: int,
    ) -> None:
        tally = self._providers.setdefault(provider, ProviderUsage())
        tally.requests += 1
        tally.input_tokens += input_tokens
        tally.cached_tokens += cached_tokens
        if agent_id:
            previous = self._last_input_tokens.get(agent_id, 0)
            # The previous prompt is a prefix of this one, so all of it but a
            # partial last block should read back cached. A shrinking prompt means
            # compaction rewrote it, so a miss is expected.
            missed = previous - cached_tokens
            if input_tokens >= previous and missed >= cache_block_tokens:
                tally.cache_misses += 1
                tally.missed_tokens += missed
            self._last_input_tokens[agent_id] = input_tokens
        if not self.zero_cost:
            tally.cost = _round_cost(tally.cost + cost)

    @property
    def total_cost(self) -> float:
        if self.zero_cost:
            return 0.0
        model, prices = _configured_prices()
        _, total = self._resolve_costs(model, prices)
        return _round_cost(total + sum(period.total_cost for period in self._history))

    def _is_subscription_agent(self, agent_id: str) -> bool:
        return bool(codex.subscription_model(self._agent_metadata.get(agent_id, {}).get("model")))

    def _agent_model_key(self, agent_id: str) -> str | None:
        return _normalize_model_key(self._agent_metadata.get(agent_id, {}).get("model"))

    def _observed_agent_cost(self, agent_id: str) -> float | None:
        model = self._agent_model_key(agent_id)
        costs = self._agent_observed_cost.get(agent_id, {})
        matching = [value for key, value in costs.items() if key in ("", model)]
        return sum(matching) if matching else None

    def _allocate_weighted(self, agent_ids: list[str], total: float) -> dict[str, float]:
        weights = self._cost_weights(agent_ids)
        total_weight = sum(weights.values())
        if not total_weight:
            return dict.fromkeys(agent_ids, 0.0)
        return {aid: total * (weights[aid] / total_weight) for aid in agent_ids}

    def _resolve_costs(
        self, model: str | None, prices: Prices | None
    ) -> tuple[dict[str, float], float]:
        if self.zero_cost:
            return dict.fromkeys(self._agent_usage, 0.0), 0.0
        if prices is not None:
            return self._resolve_configured_costs(model, prices)
        return self._resolve_unconfigured_costs()

    def _apply_model_observed_costs(
        self, costs: dict[str, float], *, skip_model: str | None = None
    ) -> float:
        extra = 0.0
        skip_key = _normalize_model_key(skip_model)
        for m_key, m_cost in self._model_observed_cost.items():
            if skip_key and m_key == skip_key:
                continue
            group = [
                aid
                for aid in self._agent_usage
                if aid not in costs
                and not self._is_subscription_agent(aid)
                and (
                    skip_model is None
                    or self._agent_metadata.get(aid, {}).get("model") != skip_model
                )
                and self._observed_agent_cost(aid) is None
                and self._agent_model_key(aid) == m_key
            ]
            if group:
                costs.update(self._allocate_weighted(group, m_cost))
            else:
                extra += m_cost
        return extra

    def _unrecorded_observed_cost(self) -> float:
        # Includes compaction/judge calls and callbacks received before SDK usage.
        return sum(
            sum(costs.values())
            - (self._observed_agent_cost(aid) or 0.0 if aid in self._agent_usage else 0.0)
            for aid, costs in self._agent_observed_cost.items()
        )

    def _resolve_configured_costs(
        self, model: str | None, prices: Prices
    ) -> tuple[dict[str, float], float]:
        costs: dict[str, float] = {}
        extra = self._apply_model_observed_costs(costs, skip_model=model)
        for aid in self._agent_usage:
            if aid not in costs:
                costs[aid] = self._configured_agent_cost(aid, model, prices)
        extra += self._unrecorded_observed_cost()
        return costs, _round_cost(sum(costs.values()) + extra)

    def _resolve_unconfigured_costs(self) -> tuple[dict[str, float], float]:
        costs: dict[str, float] = {}
        for aid in self._agent_usage:
            if self._is_subscription_agent(aid):
                costs[aid] = 0.0
            elif (observed := self._observed_agent_cost(aid)) is not None:
                costs[aid] = observed

        extra = self._apply_model_observed_costs(costs) + self._unrecorded_observed_cost()
        remaining = [aid for aid in self._agent_usage if aid not in costs]
        if self._has_unattributed_observed_cost:
            if remaining:
                costs.update(self._allocate_weighted(remaining, self._unattributed_observed_cost))
            else:
                extra += self._unattributed_observed_cost
        else:
            for aid in remaining:
                costs[aid] = self._agent_estimated_cost.get(aid, 0.0)
            extra += self._hydrated_estimated_cost

        return costs, _round_cost(sum(costs.values()) + extra)

    def _configured_agent_cost(self, agent_id: str, model: str | None, prices: Prices) -> float:
        if self._is_subscription_agent(agent_id):
            return 0.0
        if self._agent_metadata.get(agent_id, {}).get("model") == model:
            priced_usage = self._priced_agent_usage.get(agent_id, self._agent_usage[agent_id])
            return _configured_usage_cost(priced_usage, prices)
        if (observed := self._observed_agent_cost(agent_id)) is not None:
            return observed
        estimated = self._agent_estimated_cost.get(agent_id, 0.0)
        if estimated or not self._has_unattributed_observed_cost:
            return estimated
        # LiteLLM cannot price this agent's model, so it gets its token share of
        # what the providers reported; a zero would let it run past the budget.
        tokens = {
            aid: _resolve_total_tokens(u)
            for aid, u in self._agent_usage.items()
            if not self._is_subscription_agent(aid)
        }
        total = sum(tokens.values())
        return self._unattributed_observed_cost * tokens[agent_id] / total if total else 0.0

    def to_record(self) -> dict[str, Any]:
        current = self._current_record()
        if not self._history:
            return current
        history = [period._current_record() for period in self._history]
        combined: dict[str, Any] = {}
        for record in [*history, current]:
            combined = _combine_usage_records(combined, record)
        if self.zero_cost:
            combined["cost"] = 0.0
            for agent in combined["agents"]:
                agent["cost"] = 0.0
        # Flat periods, not nested resumes. Each contains only its own usage,
        # models and charges; the outer record remains the cumulative UI view.
        combined["usage_history"] = history
        combined["current_usage"] = current
        return combined

    def _current_record(self) -> dict[str, Any]:
        record = serialize_usage(self._total_usage)
        model, prices = _configured_prices()
        agent_costs, total_cost = self._resolve_costs(model, prices)
        record["cost"] = total_cost
        record["observed_cost"] = (
            _round_cost(self._observed_cost) if self._has_observed_cost else None
        )
        if self._hydrated_estimated_cost:
            record["unattributed_estimated_cost"] = self._hydrated_estimated_cost
        if self._agent_observed_cost:
            record["agent_observed_cost"] = {
                aid: {model: _round_cost(cost) for model, cost in costs.items()}
                for aid, costs in self._agent_observed_cost.items()
            }
        if self._model_observed_cost:
            record["model_observed_cost"] = {
                key: _round_cost(val) for key, val in sorted(self._model_observed_cost.items())
            }
        record["providers"] = {name: tally.model_dump() for name, tally in self._providers.items()}
        record["agents"] = []

        for agent_id in sorted(self._agent_usage):
            usage = self._agent_usage[agent_id]
            metadata = self._agent_metadata.get(agent_id, {})
            agent_record = serialize_usage(usage)
            agent_record.update(
                {
                    "agent_id": agent_id,
                    "agent_name": metadata.get("agent_name") or agent_id,
                    "model": metadata.get("model"),
                    "cost": _round_cost(agent_costs.get(agent_id, 0.0)),
                    "estimated_cost": _round_cost(self._agent_estimated_cost.get(agent_id, 0.0)),
                }
            )
            record["agents"].append(agent_record)

        return record

    def _cost_weights(self, agent_ids: list[str] | None = None) -> dict[str, float]:
        """How the scan's cost is split between agents when no prices are set by hand.

        An agent weighs its LiteLLM estimate, so tokens on a costlier model count
        for more. One LiteLLM cannot price weighs its tokens at the priced agents'
        average rate. With no estimate at all the split is by tokens.
        """
        ids = list(self._agent_usage) if agent_ids is None else agent_ids
        tokens = {
            aid: 0
            if self._is_subscription_agent(aid)
            else _resolve_total_tokens(self._agent_usage[aid])
            for aid in ids
        }
        priced = {
            aid: self._agent_estimated_cost.get(aid, 0.0)
            for aid in tokens
            if not self._is_subscription_agent(aid) and self._agent_estimated_cost.get(aid, 0.0) > 0
        }
        priced_tokens = sum(tokens[aid] for aid in priced)
        if not priced_tokens:
            return {aid: float(count) for aid, count in tokens.items()}
        rate = sum(priced.values()) / priced_tokens
        return {
            aid: 0.0 if self._is_subscription_agent(aid) else priced.get(aid, count * rate)
            for aid, count in tokens.items()
        }

    def hydrate(self, raw_usage: Any) -> None:
        self._history.clear()
        if isinstance(raw_usage, dict):
            raw_usage = cast("dict[str, Any]", raw_usage)
            history: list[Any] | None = raw_usage.get("usage_history")
            current: dict[str, Any] | None = raw_usage.get("current_usage")
            if isinstance(history, list) and isinstance(current, dict):
                for raw_period in history:
                    if isinstance(raw_period, dict):
                        period = LLMUsageLedger()
                        period._hydrate_current(raw_period)
                        self._history.append(period)
                raw_usage = current
        self._hydrate_current(raw_usage)
        if self._has_unattributed_observed_cost:
            # Capture eligibility at the resume boundary, before either a new
            # agent or a callback can alter the usage used for the old allocation.
            period = LLMUsageLedger()
            period._hydrate_current(raw_usage)
            self._history.append(period)
            self._hydrate_current({})

    def _hydrate_current(self, raw_usage: Any) -> None:
        self._total_usage = Usage()
        self._agent_usage.clear()
        self._priced_agent_usage.clear()
        self._agent_metadata.clear()
        self._agent_estimated_cost.clear()
        self._agent_observed_cost.clear()
        self._model_observed_cost.clear()
        self._unattributed_observed_cost = 0.0
        self._has_unattributed_observed_cost = False
        self._hydrated_estimated_cost = 0.0
        self._providers = {}

        if not isinstance(raw_usage, dict):
            return
        raw_usage = cast("dict[str, Any]", raw_usage)

        try:
            self._providers = _PROVIDER_USAGE.validate_python(raw_usage.get("providers") or {})
        except ValidationError:
            logger.exception("Failed to hydrate llm_usage providers from run.json")

        try:
            self._total_usage = deserialize_usage(raw_usage)
        except Exception:
            logger.exception("Failed to hydrate aggregate llm_usage from run.json")
            self._total_usage = Usage()

        self._hydrate_observed_costs(raw_usage)
        has_observed = raw_usage.get("observed_cost") is not None
        raw_agents: list[Any] = raw_usage.get("agents") or []
        for raw_agent in raw_agents:
            self._hydrate_agent(raw_agent, has_observed=has_observed)

        persisted_cost = _float_or_zero(raw_usage.get("cost"))
        self._hydrated_estimated_cost = _float_or_zero(raw_usage.get("unattributed_estimated_cost"))
        if has_observed:
            total_observed = _float_or_zero(raw_usage.get("observed_cost"))
            attributed = self._observed_cost
            if attributed == 0.0 or total_observed - attributed > 1e-9:
                self._unattributed_observed_cost = max(0.0, total_observed - attributed)
                self._has_unattributed_observed_cost = True
        elif not self._agent_usage and persisted_cost > 0:
            self._hydrated_estimated_cost = persisted_cost

    def _hydrate_observed_costs(self, raw_usage: dict[str, Any]) -> None:
        raw_model_observed = raw_usage.get("model_observed_cost")
        if isinstance(raw_model_observed, dict):
            for key, value in cast("dict[object, Any]", raw_model_observed).items():
                normalized = _normalize_model_key(key) if isinstance(key, str) else None
                amount = _float_or_zero(value)
                if normalized and amount > 0:
                    self._model_observed_cost[normalized] = amount

        raw_agent_observed = raw_usage.get("agent_observed_cost")
        if isinstance(raw_agent_observed, dict):
            for aid, costs in cast("dict[object, Any]", raw_agent_observed).items():
                if isinstance(aid, str) and isinstance(costs, dict):
                    self._agent_observed_cost[aid] = {
                        key: _float_or_zero(value)
                        for key, value in cast("dict[object, Any]", costs).items()
                        if isinstance(key, str)
                    }

    def _hydrate_agent(self, raw_agent: Any, *, has_observed: bool) -> None:
        if not isinstance(raw_agent, dict):
            return
        agent_id = str(raw_agent.get("agent_id") or "").strip()
        if not agent_id:
            return
        try:
            self._agent_usage[agent_id] = deserialize_usage(raw_agent)
        except Exception:
            logger.exception("Failed to hydrate llm_usage for agent %s", agent_id)
            self._agent_usage[agent_id] = Usage()
        self._priced_agent_usage[agent_id] = _priced_usage_from_reported(
            self._agent_usage[agent_id]
        )

        metadata: dict[str, str] = {}
        agent_name = raw_agent.get("agent_name")
        model = raw_agent.get("model")
        if isinstance(model, str) and codex.subscription_model(model):
            self._agent_estimated_cost[agent_id] = 0.0
        else:
            # An unpriced model's cost is its share of the observed cost, which is
            # worked out again as that grows rather than kept at the saved amount.
            if not has_observed or _estimate_litellm_cost(
                self._agent_usage[agent_id], model if isinstance(model, str) else None
            ):
                self._agent_estimated_cost[agent_id] = _float_or_zero(raw_agent.get("cost"))
            # A record saved since the estimate was kept has it, and it replaces the
            # amount worked out above from the agent's cost.
            self._agent_estimated_cost[agent_id] = _float_or_zero(
                raw_agent.get("estimated_cost", self._agent_estimated_cost.get(agent_id))
            )
        if isinstance(agent_name, str) and agent_name:
            metadata["agent_name"] = agent_name
        if isinstance(model, str) and model:
            metadata["model"] = model
        self._agent_metadata[agent_id] = metadata


def _sum_usage_records(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    usage = deserialize_usage(before)
    usage.add(deserialize_usage(after))
    record = serialize_usage(usage)
    for field in ("cost", "estimated_cost", "observed_cost"):
        record[field] = (
            _round_cost(_float_or_zero(before.get(field)) + _float_or_zero(after.get(field)))
            if before.get(field) is not None or after.get(field) is not None
            else None
        )
    return record


def _combine_usage_records(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Cumulative reporting only; allocation still happens within each period."""
    record = _sum_usage_records(before, after)
    agents: dict[str, dict[str, Any]] = {}
    for agent in [*before.get("agents", []), *after.get("agents", [])]:
        aid = agent["agent_id"]
        previous = agents.get(aid, {})
        agents[aid] = {**previous, **agent, **_sum_usage_records(previous, agent)}
    record["agents"] = [agents[aid] for aid in sorted(agents)]
    providers: dict[str, dict[str, Any]] = {}
    for period in (before, after):
        for name, tally in period.get("providers", {}).items():
            total = providers.setdefault(name, {})
            for field, value in tally.items():
                total[field] = total.get(field, 0) + value
    record["providers"] = providers
    return record


def _resolve_total_tokens(usage: Usage) -> int:
    total = max(0, int(usage.total_tokens or 0))
    if total > 0:
        return total
    prompt = _int_or_zero(getattr(usage, "input_tokens", 0))
    completion = _int_or_zero(getattr(usage, "output_tokens", 0))
    return prompt + completion


def _usage_has_activity(usage: Usage) -> bool:
    return bool(
        usage.requests
        or usage.input_tokens
        or usage.output_tokens
        or usage.total_tokens
        or usage.request_usage_entries
    )


def _estimate_litellm_cost(usage: Usage, model: str | None) -> float | None:
    litellm_model = _litellm_model_name(model)
    if not litellm_model:
        return None

    entries = list(usage.request_usage_entries)
    if not entries:
        return _estimate_litellm_entry_cost(usage, litellm_model)

    total = 0.0
    estimated_any = False
    for entry in entries:
        cost = _estimate_litellm_entry_cost(entry, litellm_model)
        if cost is None:
            continue
        total += cost
        estimated_any = True

    return total if estimated_any else None


def _estimate_litellm_entry_cost(entry: Any, model: str) -> float | None:
    prompt_tokens = _int_or_zero(getattr(entry, "input_tokens", 0))
    completion_tokens = _int_or_zero(getattr(entry, "output_tokens", 0))
    total_tokens = _int_or_zero(getattr(entry, "total_tokens", 0))
    if total_tokens <= 0:
        total_tokens = prompt_tokens + completion_tokens
    if total_tokens <= 0:
        return None

    usage_payload: dict[str, Any] = {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
    }
    prompt_details = _details_to_dict(getattr(entry, "input_tokens_details", None))
    completion_details = _details_to_dict(getattr(entry, "output_tokens_details", None))
    if prompt_details:
        usage_payload["prompt_tokens_details"] = prompt_details
    if completion_details:
        usage_payload["completion_tokens_details"] = completion_details

    from litellm import completion_cost

    candidates = [model]
    if "/" in model:
        candidates.append(model.rsplit("/", 1)[-1])

    for candidate in candidates:
        resolved = resolve_litellm_model(candidate)
        if not resolved:
            continue
        try:
            cost = completion_cost(
                completion_response={"model": resolved, "usage": usage_payload},
                model=resolved,
            )
        except Exception:  # nosec B112  # noqa: BLE001, S112
            continue
        if cost > 0:
            return float(cost)
    logger.debug("LiteLLM cost estimate unavailable for model %s", model)
    return None


def _litellm_model_name(model: str | None) -> str | None:
    if not model:
        return None
    normalized = model.strip()
    for prefix in ("litellm/", "any-llm/", "openai/"):
        if normalized.startswith(prefix):
            normalized = normalized.removeprefix(prefix)
            break
    return normalized or None


def _normalize_model_key(model: str | None) -> str | None:
    if not model:
        return None
    # Preserve adapter and provider prefixes: native OpenAI and LiteLLM can
    # account for the same underlying model through different connections.
    return model.strip() or None


def _details_to_dict(details: Any) -> dict[str, Any]:
    if details is None:
        return {}
    if isinstance(details, list):
        for item in details:
            result = _details_to_dict(item)
            if result:
                return result
        return {}
    if hasattr(details, "model_dump"):
        return _details_to_dict(details.model_dump())
    if not isinstance(details, dict):
        return {}
    return {str(k): v for k, v in details.items() if v is not None}


def _int_or_zero(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _float_or_zero(value: Any) -> float:
    try:
        result = float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0
    return result if result >= 0 else 0.0


def _round_cost(cost: float) -> float:
    return round(max(0.0, cost), 10)
