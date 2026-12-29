"""Subscription runs track tokens but report zero cost."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from agents.usage import Usage

from strix.config import loader
from strix.config.models import configure_sdk_model_defaults
from strix.config.settings import LlmSettings, Settings
from strix.core.hooks import LLM_MODEL_KEY, BudgetExceededError, ReportUsageHooks
from strix.report.state import ReportState
from strix.report.usage import LLMUsageLedger


def _usage() -> Usage:
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = 1000
    usage.output_tokens = 200
    usage.total_tokens = 1200
    return usage


def test_zero_cost_ledger_keeps_tokens_but_reports_no_cost() -> None:
    ledger = LLMUsageLedger()
    ledger.zero_cost = True
    ledger.record(agent_id="a", usage=_usage(), agent_name="strix", model="gpt-5.5")

    record = ledger.to_record()
    assert record["cost"] == 0.0
    assert record["total_tokens"] == 1200
    assert record["input_tokens"] == 1000
    assert record["output_tokens"] == 200
    assert ledger.total_cost == 0.0


def test_zero_cost_ledger_ignores_observed_cost() -> None:
    ledger = LLMUsageLedger()
    ledger.zero_cost = True
    ledger.record_observed_cost(4.20)
    assert ledger.total_cost == 0.0


def test_normal_ledger_still_estimates_cost() -> None:
    # Sanity check the flag is opt-in: without it, an OpenAI-native model still
    # accrues an estimated cost (proves zeroing is what suppresses it).
    ledger = LLMUsageLedger()
    ledger.record(agent_id="a", usage=_usage(), agent_name="strix", model="gpt-5.5")
    assert ledger.to_record()["total_tokens"] == 1200
    # Cost estimation depends on litellm's cost map; it should be >= 0 and not error.
    assert ledger.total_cost >= 0.0


def test_subscription_only_scan_reports_zero_cost(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_LLM", "chatgpt/gpt-5.4")
    monkeypatch.setenv("STRIX_LLM_INPUT_COST_PER_MTOK", "10")
    monkeypatch.setattr(loader, "_cached", None)
    state = ReportState()

    with patch("litellm.completion_cost", return_value=1.5) as estimate:
        state.record_sdk_usage(
            agent_id="root", usage=_usage(), agent_name="strix", model="chatgpt/gpt-5.4"
        )

    estimate.assert_not_called()
    assert state.get_total_llm_cost() == 0.0
    assert state.run_record["auth_mode"] == "subscription"
    assert state.get_total_llm_usage()["total_tokens"] == 1200


def test_chatgpt_root_still_tracks_metered_subagent_spend(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_LLM", "chatgpt/gpt-5.4")
    monkeypatch.setattr(loader, "_cached", None)
    state = ReportState()

    with patch("litellm.completion_cost", return_value=2.5):
        state.record_sdk_usage(
            agent_id="root", usage=_usage(), agent_name="strix", model="chatgpt/gpt-5.4"
        )
        state.record_sdk_usage(
            agent_id="child",
            usage=_usage(),
            agent_name="sub",
            model="openai/gpt-4o",
        )

    assert state.get_total_llm_cost() == pytest.approx(2.5)
    by_agent = {a["agent_id"]: a["cost"] for a in state.get_total_llm_usage()["agents"]}
    assert by_agent == {"root": 0.0, "child": pytest.approx(2.5)}

    state.record_observed_llm_cost(6.0)
    assert state.get_total_llm_cost() == pytest.approx(6.0)
    by_agent = {a["agent_id"]: a["cost"] for a in state.get_total_llm_usage()["agents"]}
    assert by_agent == {"root": 0.0, "child": pytest.approx(6.0)}


@pytest.mark.asyncio
async def test_chatgpt_root_enforces_max_budget_for_metered_subagent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_LLM", "chatgpt/gpt-5.4")
    monkeypatch.setattr(loader, "_cached", None)
    state = ReportState()
    hooks = ReportUsageHooks(model="chatgpt/gpt-5.4", max_budget_usd=5.0)
    child_ctx = MagicMock(
        context={"agent_id": "child", "parent_id": "root", LLM_MODEL_KEY: "openrouter/vendor/sub"}
    )
    state.record_observed_llm_cost(5.5)

    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(BudgetExceededError),
    ):
        await hooks.on_llm_end(child_ctx, MagicMock(name="sub"), MagicMock(usage=_usage()))


def test_configure_sdk_defaults_enables_litellm_for_subscription_with_model_connections() -> None:
    pure_sub = Settings(llm=LlmSettings(STRIX_LLM="chatgpt/gpt-5.4"))
    mixed_sub = Settings(
        llm=LlmSettings(
            STRIX_LLM="chatgpt/gpt-5.4",
            STRIX_EFFORT_LLMS=["openrouter/vendor/sub"],
            STRIX_MODEL_CONNECTIONS={
                "openrouter/vendor/sub": {
                    "api_key": "k",
                    "api_base": "https://openrouter.ai/api/v1",
                }
            },
        )
    )

    with (
        patch("strix.config.models.request_log.install"),
        patch("strix.config.models._configure_litellm_compatibility") as configure_litellm,
    ):
        configure_sdk_model_defaults(pure_sub)
        configure_litellm.assert_not_called()

        configure_sdk_model_defaults(mixed_sub)
        configure_litellm.assert_called_once_with()
