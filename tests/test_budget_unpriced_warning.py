"""A dollar cap that cannot be priced says so instead of reporting $0.00."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from strix.report import usage
from strix.report.state import ReportState


if TYPE_CHECKING:
    from pathlib import Path


UNPRICED = "litellm_proxy/bedrock-claude-alias"
PRICEABLE = "anthropic/claude-sonnet-4-5"


@pytest.fixture
def unpriced_model(monkeypatch: pytest.MonkeyPatch) -> None:
    """The hole from #1007: no configured prices and a model LiteLLM cannot price."""
    monkeypatch.setattr(usage, "_configured_prices", lambda: (None, None))
    monkeypatch.setattr(usage, "resolve_litellm_model", lambda _model: None)


@pytest.mark.usefixtures("unpriced_model")
def test_warns_when_a_budget_is_set_and_the_model_cannot_be_priced() -> None:
    warning = usage.unpriced_budget_warning(UNPRICED, 1.0)

    assert warning is not None
    assert UNPRICED in warning
    assert "--max-budget 1" in warning
    assert "STRIX_LLM_INPUT_COST_PER_MTOK" in warning


@pytest.mark.usefixtures("unpriced_model")
def test_stays_quiet_without_a_budget() -> None:
    assert usage.unpriced_budget_warning(UNPRICED, None) is None


def test_stays_quiet_when_prices_are_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        usage,
        "_configured_prices",
        lambda: ("litellm_proxy/bedrock-claude-alias", (1.0, 2.0, None)),
    )
    monkeypatch.setattr(usage, "resolve_litellm_model", lambda _model: None)

    assert usage.unpriced_budget_warning(UNPRICED, 1.0) is None


def test_stays_quiet_when_the_model_has_a_known_price(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(usage, "_configured_prices", lambda: (None, None))
    monkeypatch.setattr(usage, "resolve_litellm_model", lambda _model: PRICEABLE)

    assert usage.unpriced_budget_warning(PRICEABLE, 1.0) is None


def test_the_warning_is_recorded_in_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A later reader of run.json sees why the cap was inert, not just the terminal."""
    monkeypatch.chdir(tmp_path)
    state = ReportState("run_1234")
    state.set_scan_config({"budget_warning": "cost cannot be priced", "targets": []})
    state.save_run_data()

    record = json.loads((tmp_path / "strix_runs" / "run_1234" / "run.json").read_text())

    assert record["budget_warning"] == "cost cannot be priced"
