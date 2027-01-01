"""Old, unscoped charges must not be erased or redistributed by new requests."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from agents.usage import Usage, serialize_usage

from strix.core.hooks import LLM_MODEL_KEY, BudgetExceededError, ReportUsageHooks
from strix.report import usage as usage_module
from strix.report.state import ReportState
from strix.report.usage import LLMUsageLedger


MAIN = "openai/main"
PRICED = "openrouter/priced"
UNPRICED = "openrouter/unpriced"


def _usage(tokens: int = 1000) -> Usage:
    return Usage(requests=1, input_tokens=tokens, total_tokens=tokens)


@pytest.fixture(autouse=True)
def _prices(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(usage_module, "_configured_prices", lambda: (MAIN, (1.0, 1.0, None, None)))
    monkeypatch.setattr(
        usage_module,
        "_estimate_litellm_cost",
        lambda usage, model: usage.total_tokens * 0.0001 if model in (MAIN, PRICED) else None,
    )


def _legacy(child: str | None = UNPRICED) -> dict[str, Any]:
    agents = [("root", MAIN)]
    if child:
        agents.append(("child", child))
    total_usage = _usage(1000 * len(agents))
    total_usage.requests = len(agents)
    return {
        **serialize_usage(total_usage),
        "cost": 0.001 + (2.0 if child == UNPRICED else 0.1 if child else 0.0),
        "observed_cost": 4.0,
        "agents": [
            {
                **serialize_usage(_usage()),
                "agent_id": aid,
                "model": model,
                "cost": 0.001 if aid == "root" else 2.0 if model == UNPRICED else 0.1,
                "estimated_cost": 0.1 if model in (MAIN, PRICED) else 0.0,
            }
            for aid, model in agents
        ],
    }


def _costs(ledger: LLMUsageLedger) -> dict[str, float]:
    return {row["agent_id"]: row["cost"] for row in ledger.to_record()["agents"]}


def _resume(record: dict[str, Any]) -> LLMUsageLedger:
    ledger = LLMUsageLedger()
    ledger.hydrate(json.loads(json.dumps(record)))
    return ledger


@pytest.mark.parametrize("model,old_cost", [(UNPRICED, 2.0), (PRICED, 0.1)])
@pytest.mark.parametrize("charge_first", [True, False])
@pytest.mark.parametrize("saved_estimates", [True, False])
def test_first_scoped_charge_preserves_historical_child_spend(
    model: str, old_cost: float, charge_first: bool, saved_estimates: bool
) -> None:
    record = _legacy(model)
    if not saved_estimates:
        for agent in record["agents"]:
            agent.pop("estimated_cost")
    ledger = _resume(record)
    assert _costs(ledger)["child"] == pytest.approx(old_cost)

    if charge_first:
        ledger.record_observed_cost(0.3, agent_id="child", model=model)
    ledger.record(agent_id="child", model=model, usage=_usage(10_000))
    if not charge_first:
        ledger.record_observed_cost(0.3, agent_id="child", model=model)

    assert _costs(ledger) == pytest.approx({"root": 0.001, "child": old_cost + 0.3})
    assert ledger.total_cost == pytest.approx(0.001 + old_cost + 0.3)
    assert _costs(_resume(ledger.to_record())) == pytest.approx(_costs(ledger))


@pytest.mark.parametrize("existing_child", [None, UNPRICED, PRICED])
@pytest.mark.parametrize("new_model", [UNPRICED, PRICED])
def test_new_children_get_no_historical_spend(existing_child: str | None, new_model: str) -> None:
    ledger = _resume(_legacy(existing_child))
    old_costs = _costs(ledger)
    old_total = ledger.total_cost

    # Resume before the first callback too: the old/new distinction must persist
    # even when a newly created child has usage but no attributed charge yet.
    ledger.record(agent_id="new", model=new_model, usage=_usage(50_000))
    ledger = _resume(ledger.to_record())
    ledger.record_observed_cost(0.3, agent_id="new", model=new_model)
    assert _costs(ledger) == pytest.approx({**old_costs, "new": 0.3})
    assert ledger.total_cost == pytest.approx(old_total + 0.3)

    again = _resume(ledger.to_record())
    again.record(agent_id="new", model=new_model, usage=_usage(100))
    again.record_observed_cost(0.2, agent_id="new", model=new_model)
    assert _costs(again) == pytest.approx({**old_costs, "new": 0.5})
    assert again.total_cost == pytest.approx(old_total + 0.5)


def test_later_root_usage_does_not_change_old_child_allocation() -> None:
    ledger = _resume(_legacy())
    ledger.record(agent_id="root", model=MAIN, usage=_usage(9000))
    assert _costs(ledger) == pytest.approx({"root": 0.01, "child": 2.0})
    assert ledger.to_record()["input_tokens"] == 11_000


def test_legacy_unscoped_cost_without_manual_prices_is_not_reassigned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(usage_module, "_configured_prices", lambda: (None, None))
    ledger = _resume(_legacy(PRICED))
    assert _costs(ledger) == pytest.approx({"root": 2.0, "child": 2.0})
    ledger.record(agent_id="child", model=PRICED, usage=_usage(1000))
    ledger.record_observed_cost(0.3, agent_id="child", model=PRICED)
    ledger.record(agent_id="new", model=PRICED, usage=_usage(1000))
    ledger.record_observed_cost(0.2, agent_id="new", model=PRICED)
    assert _costs(ledger) == pytest.approx({"root": 2.0, "child": 2.3, "new": 0.2})
    assert ledger.total_cost == pytest.approx(4.5)
    assert _costs(_resume(ledger.to_record())) == pytest.approx(_costs(ledger))


def test_each_unscoped_balance_keeps_its_own_eligible_agents_on_later_resumes() -> None:
    ledger = _resume(_legacy())
    ledger.record(agent_id="new", model=UNPRICED, usage=_usage(5000))
    ledger.record_observed_cost(0.3)
    ledger = _resume(ledger.to_record())
    ledger.record(agent_id="later", model=UNPRICED, usage=_usage(10_000))
    ledger.record_observed_cost(0.2, agent_id="later", model=UNPRICED)
    assert _costs(ledger) == pytest.approx({"root": 0.001, "child": 2.0, "new": 0.3, "later": 0.2})
    assert ledger.total_cost == pytest.approx(2.501)
    record = ledger.to_record()
    for _ in range(3):
        ledger = _resume(record)
        assert ledger.to_record() == record
        assert ledger.total_cost == pytest.approx(2.501)


def test_changing_an_old_childs_model_does_not_replace_its_historical_spend() -> None:
    ledger = _resume(_legacy())
    ledger.record(agent_id="child", model=PRICED, usage=_usage())
    ledger.record_observed_cost(0.3, agent_id="child", model=PRICED)
    assert _costs(ledger) == pytest.approx({"root": 0.001, "child": 2.3})
    assert _costs(_resume(ledger.to_record())) == pytest.approx(_costs(ledger))


def test_history_and_new_usage_report_tokens_and_provider_totals_once() -> None:
    record = _legacy()
    record["providers"] = {"test": {"requests": 2, "input_tokens": 2000, "cost": 4.0}}
    ledger = _resume(record)
    ledger.record(agent_id="child", model=UNPRICED, usage=_usage(500))
    ledger.record_observed_cost(0.3, agent_id="child", model=UNPRICED)
    ledger.record_provider(
        "test",
        agent_id="child",
        input_tokens=500,
        cached_tokens=0,
        cost=0.3,
        cache_block_tokens=128,
    )
    combined = ledger.to_record()
    assert combined["requests"] == 3
    assert combined["input_tokens"] == 2500
    assert combined["observed_cost"] == pytest.approx(4.3)
    assert combined["providers"]["test"]["input_tokens"] == 2500
    assert combined["providers"]["test"]["cost"] == pytest.approx(4.3)
    again = _resume(combined)
    assert again.to_record() == combined


def test_hydrating_again_replaces_the_old_history_instead_of_adding_it() -> None:
    ledger = _resume(_legacy())
    snapshot = ledger.to_record()
    ledger.hydrate(snapshot)
    ledger.hydrate(snapshot)
    assert ledger.total_cost == pytest.approx(2.001)
    ledger.hydrate({})
    assert ledger.total_cost == 0.0


@pytest.mark.asyncio
async def test_budget_stops_after_legacy_plus_new_child_spend(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = ReportState()
    monkeypatch.setattr(state, "save_run_data", lambda: None)
    state._llm_usage.hydrate(_legacy())
    state.record_observed_llm_cost(0.1, agent_id="child", model=UNPRICED)
    hook = ReportUsageHooks(model=MAIN, max_budget_usd=2.05)
    context = MagicMock(context={"agent_id": "child", "parent_id": "root", LLM_MODEL_KEY: UNPRICED})
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(BudgetExceededError),
    ):
        await hook.on_llm_end(context, MagicMock(), MagicMock(usage=_usage()))
    assert state.get_total_llm_cost() == pytest.approx(2.101)
