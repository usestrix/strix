"""Tests for how a scan's cost is split between agents on differently priced models."""

from __future__ import annotations

import pytest
from agents.usage import Usage

from strix.report import usage as usage_module
from strix.report.usage import LLMUsageLedger


# USD per token, as LiteLLM would estimate it. A model not listed cannot be priced.
_RATES = {"openai/cheap": 0.0001, "openai/pricey": 0.0009}


@pytest.fixture(autouse=True)
def _prices(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(usage_module, "_configured_prices", lambda: (None, None))
    monkeypatch.setattr(
        usage_module,
        "_estimate_litellm_cost",
        lambda usage, model: _RATES.get(model or "", 0.0) * usage.total_tokens or None,
    )


def _ledger(agents: dict[str, tuple[str, int]]) -> LLMUsageLedger:
    ledger = LLMUsageLedger()
    for agent_id, (model, tokens) in agents.items():
        usage = Usage(requests=1, input_tokens=tokens, total_tokens=tokens)
        ledger.record(agent_id=agent_id, usage=usage, model=model)
    return ledger


def _costs(ledger: LLMUsageLedger) -> dict[str, float]:
    return {agent["agent_id"]: agent["cost"] for agent in ledger.to_record()["agents"]}


def test_a_reported_cost_is_split_by_model_price_not_by_tokens() -> None:
    ledger = _ledger({"low": ("openai/cheap", 1000), "high": ("openai/pricey", 1000)})
    ledger.record_observed_cost(2.0)

    costs = _costs(ledger)

    assert costs == {"low": pytest.approx(0.2), "high": pytest.approx(1.8)}
    assert sum(costs.values()) == pytest.approx(ledger.total_cost)


def test_an_estimated_cost_gives_each_agent_its_own_estimate() -> None:
    ledger = _ledger({"low": ("openai/cheap", 3000), "high": ("openai/pricey", 1000)})

    assert _costs(ledger) == {"low": pytest.approx(0.3), "high": pytest.approx(0.9)}
    assert ledger.total_cost == pytest.approx(1.2)


def test_an_unpriced_agent_weighs_its_tokens_at_the_priced_agents_average_rate() -> None:
    ledger = _ledger(
        {
            "low": ("openai/cheap", 1000),
            "high": ("openai/pricey", 1000),
            "unknown": ("gateway/unpriced", 2000),
        }
    )
    ledger.record_observed_cost(4.0)

    # The priced agents average $0.0005 a token, so 2000 unpriced tokens weigh $1.00.
    assert _costs(ledger) == {
        "low": pytest.approx(0.2),
        "high": pytest.approx(1.8),
        "unknown": pytest.approx(2.0),
    }


def test_with_no_estimate_at_all_the_cost_is_split_by_tokens() -> None:
    ledger = _ledger({"a": ("gateway/x", 1000), "b": ("gateway/y", 3000)})
    ledger.record_observed_cost(4.0)

    assert _costs(ledger) == {"a": pytest.approx(1.0), "b": pytest.approx(3.0)}


def test_a_resumed_scan_keeps_splitting_by_model_price() -> None:
    ledger = _ledger({"low": ("openai/cheap", 1000), "high": ("openai/pricey", 1000)})
    ledger.record_observed_cost(2.0)
    resumed = LLMUsageLedger()
    resumed.hydrate(ledger.to_record())

    assert _costs(resumed) == pytest.approx(_costs(ledger))

    for each in (ledger, resumed):
        each.record(
            agent_id="low",
            usage=Usage(requests=1, input_tokens=8000, total_tokens=8000),
            model="openai/cheap",
        )
        each.record_observed_cost(1.6)

    # Estimates are now $0.90 each, so the $3.60 reported is split evenly.
    assert _costs(resumed) == pytest.approx(_costs(ledger))
    assert _costs(resumed) == {"low": pytest.approx(1.8), "high": pytest.approx(1.8)}


def test_a_record_saved_without_estimates_still_loads() -> None:
    ledger = _ledger({"low": ("openai/cheap", 1000), "high": ("openai/pricey", 1000)})
    record = ledger.to_record()
    for agent in record["agents"]:
        del agent["estimated_cost"]
    resumed = LLMUsageLedger()

    resumed.hydrate(record)

    assert _costs(resumed) == pytest.approx(_costs(ledger))
