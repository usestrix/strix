"""Tests for budget enforcement in ReportUsageHooks."""

from __future__ import annotations

import itertools
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest
from agents.usage import Usage

from strix.config import loader
from strix.core.agents import AgentCoordinator
from strix.core.hooks import (
    BudgetExceededError,
    BudgetPausedError,
    ReportUsageHooks,
    SubagentBudgetReservedError,
    recomputed_budget_flags,
)
from strix.report.usage import LLMUsageLedger


if TYPE_CHECKING:
    from pathlib import Path


def _make_hooks(max_budget: float | None) -> ReportUsageHooks:
    return ReportUsageHooks(model="test-model", max_budget_usd=max_budget)


def _make_report_state(cost: float) -> MagicMock:
    state = MagicMock()
    state.get_total_llm_cost.return_value = cost
    state.record_sdk_usage = MagicMock()
    return state


def _make_context(agent_id: str = "test-agent", parent_id: str | None = None) -> MagicMock:
    ctx: MagicMock = MagicMock()
    ctx.context = {"agent_id": agent_id, "parent_id": parent_id}
    return ctx


def _make_warn_context(
    *,
    requests: int,
    parent_id: str | None = None,
    agent_id: str = "test-agent",
) -> MagicMock:
    ctx: MagicMock = MagicMock()
    ctx.context = {"agent_id": agent_id, "parent_id": parent_id}
    ctx.usage = MagicMock()
    ctx.usage.requests = requests
    return ctx


@pytest.mark.asyncio
async def test_no_budget_never_raises() -> None:
    hooks = _make_hooks(None)
    state = _make_report_state(9999.0)
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_end(_make_context(), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_under_budget_does_not_raise() -> None:
    hooks = _make_hooks(10.0)
    state = _make_report_state(9.99)
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_end(_make_context(), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_at_budget_raises() -> None:
    hooks = _make_hooks(10.0)
    state = _make_report_state(10.0)
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(BudgetExceededError),
    ):
        await hooks.on_llm_end(_make_context(), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_over_budget_raises() -> None:
    hooks = _make_hooks(10.0)
    state = _make_report_state(10.01)
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(BudgetExceededError),
    ):
        await hooks.on_llm_end(_make_context(), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_manual_rates_make_unpriced_model_trip_budget(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("STRIX_LLM", "test-model")
    monkeypatch.setenv("STRIX_LLM_INPUT_COST_PER_MTOK", "10")
    monkeypatch.delenv("STRIX_LLM_OUTPUT_COST_PER_MTOK", raising=False)
    monkeypatch.delenv("STRIX_LLM_CACHED_INPUT_COST_PER_MTOK", raising=False)
    monkeypatch.setattr(loader, "_override", tmp_path / "missing.json")
    monkeypatch.setattr(loader, "_cached", None)
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = 1000
    usage.total_tokens = 1000
    ledger = LLMUsageLedger()

    class ReportState:
        def record_sdk_usage(self, **kwargs: Any) -> None:
            ledger.record(**kwargs)

        def get_total_llm_cost(self) -> float:
            return ledger.total_cost

    hooks = _make_hooks(0.005)
    response: Any = SimpleNamespace(usage=usage)
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=ReportState()),
        pytest.raises(BudgetExceededError),
    ):
        await hooks.on_llm_end(_make_context(), MagicMock(), response)


@pytest.mark.asyncio
async def test_budget_check_uses_live_cost_accessor() -> None:
    # The check must read the live ledger, not the persisted run-record snapshot,
    # so it stays accurate even when a save fails after a usage record.
    hooks = _make_hooks(5.0)
    state = _make_report_state(6.0)
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(BudgetExceededError),
    ):
        await hooks.on_llm_end(_make_context(), MagicMock(), MagicMock())
    state.get_total_llm_cost.assert_called_once()
    state.get_total_llm_usage.assert_not_called()


@pytest.mark.asyncio
async def test_error_message_includes_amounts() -> None:
    hooks = _make_hooks(5.0)
    state = _make_report_state(7.1234)
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        with pytest.raises(BudgetExceededError, match=r"\$5\.00") as exc_info:
            await hooks.on_llm_end(_make_context(), MagicMock(), MagicMock())
        assert "7.1234" in str(exc_info.value)


@pytest.mark.asyncio
async def test_subagent_stops_at_reserve() -> None:
    hooks = _make_hooks(10.0)
    state = _make_report_state(9.0)
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(SubagentBudgetReservedError),
    ):
        await hooks.on_llm_end(_make_context(parent_id="root-1"), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_subagent_below_reserve_does_not_raise() -> None:
    hooks = _make_hooks(10.0)
    state = _make_report_state(8.99)
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_end(_make_context(parent_id="root-1"), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_subagent_overshoot_to_full_budget_triggers_scan_wide_stop() -> None:
    hooks = _make_hooks(10.0)
    state = _make_report_state(10.5)
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(BudgetExceededError),
    ):
        await hooks.on_llm_end(_make_context(parent_id="root-1"), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_root_keeps_running_inside_reserve() -> None:
    hooks = _make_hooks(10.0)
    state = _make_report_state(9.5)
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_end(_make_context(parent_id=None), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_root_hard_stop_stays_at_full_budget() -> None:
    hooks = _make_hooks(10.0)
    state = _make_report_state(10.0)
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(BudgetExceededError),
    ):
        await hooks.on_llm_end(_make_context(parent_id=None), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_budget_warning_mentions_reserve() -> None:
    hooks = ReportUsageHooks(model="test-model", max_budget_usd=10.0)
    state = _make_report_state(7.5)
    root_items: list[Any] = []
    sub_items: list[Any] = []
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_start(
            _make_warn_context(requests=0, parent_id=None), MagicMock(), None, root_items
        )
        await hooks.on_llm_start(
            _make_warn_context(requests=0, parent_id="root-1"), MagicMock(), None, sub_items
        )
    assert "stopped at 90%" in root_items[0]["content"]
    assert "stopped at 90%" in sub_items[0]["content"]
    assert "root agent's final report" in sub_items[0]["content"]


@pytest.mark.asyncio
async def test_subagent_critical_budget_warning_reachable_before_reserve() -> None:
    hooks = ReportUsageHooks(model="test-model", max_budget_usd=10.0)
    state = _make_report_state(8.6)
    sub_items: list[Any] = []
    root_items: list[Any] = []
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_start(
            _make_warn_context(requests=0, parent_id="root-1"), MagicMock(), None, sub_items
        )
        await hooks.on_llm_start(
            _make_warn_context(requests=0, parent_id=None), MagicMock(), None, root_items
        )
    assert "[CRITICAL]" in sub_items[0]["content"]
    assert "[URGENT]" in root_items[0]["content"]


@pytest.mark.parametrize(
    ("parent_id", "cost", "expected"),
    [
        ("root-1", 0.0, None),
        ("root-1", 8.9999, None),
        ("root-1", 9.0, SubagentBudgetReservedError),
        ("root-1", 9.0001, SubagentBudgetReservedError),
        ("root-1", 9.5, SubagentBudgetReservedError),
        ("root-1", 9.9999, SubagentBudgetReservedError),
        ("root-1", 10.0, BudgetExceededError),
        ("root-1", 10.0001, BudgetExceededError),
        ("root-1", 25.0, BudgetExceededError),
        (None, 0.0, None),
        (None, 8.9999, None),
        (None, 9.0, None),
        (None, 9.5, None),
        (None, 9.9999, None),
        (None, 10.0, BudgetExceededError),
        (None, 10.0001, BudgetExceededError),
        (None, 25.0, BudgetExceededError),
    ],
)
@pytest.mark.asyncio
async def test_budget_enforcement_decision_table(
    parent_id: str | None, cost: float, expected: type[Exception] | None
) -> None:
    hooks = _make_hooks(10.0)
    state = _make_report_state(cost)
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        if expected is None:
            await hooks.on_llm_end(_make_context(parent_id=parent_id), MagicMock(), MagicMock())
        else:
            with pytest.raises(expected):
                await hooks.on_llm_end(_make_context(parent_id=parent_id), MagicMock(), MagicMock())
    state.record_sdk_usage.assert_called_once()


@pytest.mark.asyncio
async def test_no_raise_when_report_state_none() -> None:
    hooks = _make_hooks(1.0)
    with patch("strix.core.hooks.get_global_report_state", return_value=None):
        # Should return early without raising, even with budget set
        await hooks.on_llm_end(_make_context(), MagicMock(), MagicMock())


@pytest.mark.parametrize("bad_budget", [0.0, -0.01, -5.0])
def test_non_positive_budget_rejected(bad_budget: float) -> None:
    with pytest.raises(ValueError, match="greater than 0"):
        ReportUsageHooks(model="test-model", max_budget_usd=bad_budget)


def test_budget_exceeded_error_is_runtime_error() -> None:
    err = BudgetExceededError("test")
    assert isinstance(err, RuntimeError)


def test_non_positive_max_turns_rejected() -> None:
    with pytest.raises(ValueError, match="positive integer"):
        ReportUsageHooks(model="test-model", max_turns=0)


@pytest.mark.asyncio
async def test_no_turn_warning_below_first_band() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    items: list[Any] = []
    await hooks.on_llm_start(_make_warn_context(requests=68), MagicMock(), None, items)
    assert items == []


@pytest.mark.asyncio
async def test_turn_warning_notice_band() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    items: list[Any] = []
    await hooks.on_llm_start(_make_warn_context(requests=69), MagicMock(), None, items)
    assert len(items) == 1
    content = items[0]["content"]
    assert "[NOTICE]" in content
    assert "finish_scan" in content


@pytest.mark.asyncio
async def test_turn_warning_escalates_and_names_subagent_tool() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    items: list[Any] = []
    await hooks.on_llm_start(
        _make_warn_context(requests=95, parent_id="root-1"), MagicMock(), None, items
    )
    assert len(items) == 1
    content = items[0]["content"]
    assert "[CRITICAL]" in content
    assert "agent_finish" in content


@pytest.mark.asyncio
async def test_turn_warning_root_directive_distinct_from_subagent() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)

    root_items: list[Any] = []
    await hooks.on_llm_start(
        _make_warn_context(requests=85, parent_id=None), MagicMock(), None, root_items
    )
    root = root_items[0]["content"]

    sub_items: list[Any] = []
    await hooks.on_llm_start(
        _make_warn_context(requests=85, parent_id="root-1"), MagicMock(), None, sub_items
    )
    sub = sub_items[0]["content"]

    assert root != sub
    assert "root agent" in root
    assert "finish_scan" in root
    assert "agent_finish" not in root
    assert "whole scan" in root
    assert "sub-agent" in sub
    assert "agent_finish" in sub
    assert "finish_scan" not in sub
    assert "confirmed" in sub


@pytest.mark.asyncio
async def test_budget_warning_root_directive_distinct_from_subagent() -> None:
    hooks = ReportUsageHooks(model="test-model", max_budget_usd=10.0)
    state = _make_report_state(8.6)

    root_items: list[Any] = []
    sub_items: list[Any] = []
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_start(
            _make_warn_context(requests=0, parent_id=None), MagicMock(), None, root_items
        )
        await hooks.on_llm_start(
            _make_warn_context(requests=0, parent_id="root-1"), MagicMock(), None, sub_items
        )

    root = root_items[0]["content"]
    sub = sub_items[0]["content"]
    assert "finish_scan" in root and "agent_finish" not in root
    assert "agent_finish" in sub and "finish_scan" not in sub
    assert "confirmed" in sub


@pytest.mark.asyncio
async def test_root_directive_names_the_coordinators_finish_tool() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    coordinator = AgentCoordinator()
    coordinator.root_finish_tool = "finish_pr_review"
    ctx = _make_warn_context(requests=85, parent_id=None)
    ctx.context["coordinator"] = coordinator

    items: list[Any] = []
    await hooks.on_llm_start(ctx, MagicMock(), None, items)

    assert "finish_pr_review" in items[0]["content"]
    assert "finish_scan" not in items[0]["content"]


@pytest.mark.parametrize("parent_id", [None, "root-1"])
@pytest.mark.asyncio
async def test_turn_warning_directive_escalates_per_stage(parent_id: str | None) -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    contents: dict[str, str] = {}
    for label, requests in (("notice", 69), ("urgent", 85), ("critical", 95)):
        items: list[Any] = []
        await hooks.on_llm_start(
            _make_warn_context(requests=requests, parent_id=parent_id), MagicMock(), None, items
        )
        contents[label] = items[0]["content"]

    assert len({contents["notice"], contents["urgent"], contents["critical"]}) == 3
    assert "[NOTICE]" in contents["notice"] and "begin planning" in contents["notice"]
    assert "[URGENT]" in contents["urgent"] and "prioritize" in contents["urgent"]
    assert "[CRITICAL]" in contents["critical"] and "STOP" in contents["critical"]


@pytest.mark.asyncio
async def test_no_turn_warning_when_max_turns_unset() -> None:
    hooks = ReportUsageHooks(model="test-model")
    items: list[Any] = []
    await hooks.on_llm_start(_make_warn_context(requests=999), MagicMock(), None, items)
    assert items == []


@pytest.mark.asyncio
async def test_no_budget_warning_below_first_band() -> None:
    hooks = ReportUsageHooks(model="test-model", max_budget_usd=10.0)
    state = _make_report_state(6.9)
    items: list[Any] = []
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_start(_make_warn_context(requests=0), MagicMock(), None, items)
    assert items == []


@pytest.mark.asyncio
async def test_budget_warning_broadcast_content() -> None:
    hooks = ReportUsageHooks(model="test-model", max_budget_usd=10.0)
    state = _make_report_state(9.6)
    items: list[Any] = []
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_start(_make_warn_context(requests=0), MagicMock(), None, items)
    assert len(items) == 1
    content = items[0]["content"]
    assert "[CRITICAL]" in content
    assert "shared across every agent" in content


@pytest.mark.asyncio
async def test_turn_and_budget_warnings_stack() -> None:
    hooks = ReportUsageHooks(model="test-model", max_budget_usd=10.0, max_turns=100)
    state = _make_report_state(8.6)
    items: list[Any] = []
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_start(_make_warn_context(requests=89), MagicMock(), None, items)
    assert len(items) == 2
    joined = " ".join(i["content"] for i in items)
    assert "Turn budget" in joined
    assert "cost budget" in joined


def _make_interactive_hooks(max_budget: float | None) -> ReportUsageHooks:
    return ReportUsageHooks(model="test-model", max_budget_usd=max_budget, interactive=True)


@pytest.mark.asyncio
async def test_interactive_at_budget_pauses_instead_of_stopping() -> None:
    hooks = _make_interactive_hooks(10.0)
    state = _make_report_state(10.0)
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(BudgetPausedError),
    ):
        await hooks.on_llm_end(_make_context(parent_id=None), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_interactive_subagent_has_no_reserve() -> None:
    hooks = _make_interactive_hooks(10.0)
    state = _make_report_state(9.5)
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_end(_make_context(parent_id="root-1"), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_interactive_subagent_pauses_at_full_budget() -> None:
    hooks = _make_interactive_hooks(10.0)
    state = _make_report_state(10.5)
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(BudgetPausedError),
    ):
        await hooks.on_llm_end(_make_context(parent_id="root-1"), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_extend_budget_lifts_the_pause() -> None:
    hooks = _make_interactive_hooks(10.0)
    state = _make_report_state(10.5)
    hooks.extend_budget()
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_end(_make_context(parent_id=None), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_extend_budget_adds_original_amount_each_time() -> None:
    hooks = _make_interactive_hooks(10.0)
    hooks.extend_budget()
    hooks.extend_budget()
    state = _make_report_state(29.9)
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_end(_make_context(parent_id=None), MagicMock(), MagicMock())
    state = _make_report_state(30.0)
    with (
        patch("strix.core.hooks.get_global_report_state", return_value=state),
        pytest.raises(BudgetPausedError),
    ):
        await hooks.on_llm_end(_make_context(parent_id=None), MagicMock(), MagicMock())


@pytest.mark.asyncio
async def test_interactive_subagent_uses_root_warning_bands() -> None:
    hooks = _make_interactive_hooks(10.0)
    state = _make_report_state(7.4)
    items: list[Any] = []
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await hooks.on_llm_start(
            _make_warn_context(requests=0, parent_id="root-1"), MagicMock(), None, items
        )
    assert len(items) == 1
    content = items[0]["content"]
    assert "[NOTICE]" in content
    assert "paused until the user chooses to continue" in content
    assert "reserve" not in content.lower()


@pytest.mark.parametrize(
    ("cost", "max_budget", "interactive", "expected"),
    [
        (0.0, None, False, (False, False)),
        (100.0, None, False, (False, False)),
        (5.0, 10.0, False, (False, False)),
        (9.0, 10.0, False, (False, True)),
        (10.0, 10.0, False, (True, True)),
        (10.0, 20.0, False, (False, False)),
        (10.0, 10.0, True, (False, False)),
    ],
)
def test_recomputed_budget_flags(
    cost: float,
    max_budget: float | None,
    interactive: bool,
    expected: tuple[bool, bool],
) -> None:
    assert recomputed_budget_flags(cost, max_budget, interactive=interactive) == expected


@pytest.mark.asyncio
async def test_turn_limit_warns_ten_before_and_repeats_past_it() -> None:
    hooks = ReportUsageHooks(model="test-model")
    noticed = []
    for requests in range(40):
        ctx = _make_warn_context(requests=requests, parent_id="root-1")
        ctx.context["turn_limit"] = 25
        items: list[Any] = []
        await hooks.on_llm_start(ctx, MagicMock(), None, items)
        if items:
            noticed.append((requests + 1, items[0]["content"]))

    assert [turn for turn, _ in noticed] == [15, 25, 30, 35, 40]
    assert "15 of your 25-turn limit" in noticed[0][1]
    assert "past your 25-turn limit" in noticed[1][1]


@pytest.mark.asyncio
async def test_turn_notices_name_the_subagents_own_finish_tool() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    for requests in (14, 95):
        ctx = _make_warn_context(requests=requests, parent_id="root-1")
        ctx.context.update(turn_limit=25, finish_tool="validator_finish")
        items: list[Any] = []
        await hooks.on_llm_start(ctx, MagicMock(), None, items)
        assert "validator_finish" in items[-1]["content"]
        assert "agent_finish" not in items[-1]["content"]


@pytest.mark.asyncio
async def test_no_turn_limit_no_notice() -> None:
    hooks = ReportUsageHooks(model="test-model")
    items: list[Any] = []
    await hooks.on_llm_start(
        _make_warn_context(requests=14, parent_id="root-1"), MagicMock(), None, items
    )
    assert items == []


# --- Pinned notices: shown once per event, then replayed in place (prompt caching) ---


def _history(length: int) -> list[Any]:
    """The first ``length`` items of a session history that only ever grows."""
    return [{"role": "assistant", "content": f"step {index}"} for index in range(length)]


def _notices(items: list[Any]) -> list[str]:
    return [item["content"] for item in items if item["role"] == "user"]


async def _request(
    hooks: ReportUsageHooks, ctx: MagicMock, *, requests: int, history: int
) -> list[Any]:
    """One model call: the input is rebuilt from the session, then the hook runs."""
    ctx.usage.requests = requests
    items = _history(history)
    await hooks.on_llm_start(ctx, MagicMock(), None, items)
    return items


@pytest.mark.asyncio
async def test_notice_shows_once_per_band_and_stays_in_place() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    ctx = _make_warn_context(requests=0)

    first = await _request(hooks, ctx, requests=69, history=3)
    assert len(_notices(first)) == 1
    assert first[3]["content"].startswith("[NOTICE] Turn budget: 70/100")

    # Same band on later calls: no new notice, and the old one has not moved or changed.
    for requests, history in ((70, 5), (75, 9), (83, 20)):
        items = await _request(hooks, ctx, requests=requests, history=history)
        assert _notices(items) == _notices(first)
        assert items[3] == first[3]
        assert len(items) == history + 1


@pytest.mark.asyncio
async def test_each_request_is_a_prefix_of_the_next_across_bands() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    ctx = _make_warn_context(requests=0)
    sent: list[list[Any]] = []
    for step, turn in enumerate((69, 75, 85, 90, 94, 95, 96, 97, 98, 99)):
        sent.append(await _request(hooks, ctx, requests=turn - 1, history=2 + 2 * step))

    for earlier, later in itertools.pairwise(sent):
        assert later[: len(earlier)] == earlier

    notices = _notices(sent[-1])
    assert [notice.split("]")[0].lstrip("[") for notice in notices] == [
        "NOTICE",
        "URGENT",
        "CRITICAL",
        "CRITICAL",
        "CRITICAL",
    ]
    joined = " ".join(notices)
    assert "Turn budget: 97/100" in joined
    assert "Turn budget: 99/100" in joined
    assert "About 1 turn(s) remain" in joined
    assert _notices(sent[0]) == []


@pytest.mark.asyncio
async def test_turn_limit_notice_stays_in_history_after_its_turn(
    caplog: pytest.LogCaptureFixture,
) -> None:
    hooks = ReportUsageHooks(model="test-model")
    ctx = _make_warn_context(requests=0, parent_id="root-1")
    ctx.context["turn_limit"] = 25

    with caplog.at_level("INFO", logger="strix.core.hooks"):
        shown = await _request(hooks, ctx, requests=14, history=4)
        assert "15 of your 25-turn limit" in shown[4]["content"]
        later = await _request(hooks, ctx, requests=15, history=6)
        again = await _request(hooks, ctx, requests=16, history=8)

    assert later[4] == shown[4]
    assert later[:5] == shown
    assert again[:7] == later
    assert len(_notices(again)) == 1
    logged = [r for r in caplog.records if "Turn-limit notice" in r.getMessage()]
    assert len(logged) == 1


@pytest.mark.asyncio
async def test_compaction_drops_pins_and_reannounces_the_current_band() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    ctx = _make_warn_context(requests=0)
    await _request(hooks, ctx, requests=69, history=10)
    before = await _request(hooks, ctx, requests=85, history=20)
    assert len(_notices(before)) == 2

    # The history was compacted to fewer items than the pinned positions allow.
    after = await _request(hooks, ctx, requests=86, history=4)
    assert len(after) == 5
    assert _notices(after) == [after[4]["content"]]
    assert after[4]["content"].startswith("[URGENT] Turn budget: 87/100")

    # The re-announced notice is pinned in turn.
    following = await _request(hooks, ctx, requests=87, history=6)
    assert following[:5] == after
    assert len(_notices(following)) == 1


@pytest.mark.asyncio
async def test_compaction_is_detected_when_the_history_stays_long() -> None:
    # A compacted history can still be longer than every pinned position. The old notice
    # must not land at its old index in the middle of unrelated retained history.
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    ctx = _make_warn_context(requests=0)
    before = await _request(hooks, ctx, requests=69, history=10)
    assert before[10]["content"].startswith("[NOTICE] Turn budget: 70/100")

    ctx.usage.requests = 75
    compacted: list[Any] = [
        {"role": "assistant", "content": f"after compaction {i}"} for i in range(40)
    ]
    await hooks.on_llm_start(ctx, MagicMock(), None, compacted)

    assert len(compacted) == 41
    assert compacted[10]["content"] == "after compaction 10"
    assert _notices(compacted) == [compacted[40]["content"]]
    assert compacted[40]["content"].startswith("[NOTICE] Turn budget: 76/100")


@pytest.mark.asyncio
async def test_two_notices_pinned_on_the_same_call_replay_in_order() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100, max_budget_usd=10.0)
    ctx = _make_warn_context(requests=0)
    report_state = MagicMock()
    report_state.get_total_llm_cost.return_value = 7.5
    with patch("strix.core.hooks.get_global_report_state", return_value=report_state):
        first = await _request(hooks, ctx, requests=69, history=4)
        later = await _request(hooks, ctx, requests=70, history=8)
    assert len(_notices(first)) == 2
    assert later[: len(first)] == first
    assert len(_notices(later)) == 2


@pytest.mark.asyncio
async def test_an_extended_budget_announces_its_own_bands() -> None:
    # An interactive run that showed every band for $10 is continued with $20. Spend
    # approaching $20 must be warned about again; the stage numbers alone look "shown".
    hooks = ReportUsageHooks(model="test-model", max_budget_usd=10.0, interactive=True)
    ctx = _make_warn_context(requests=0)
    report_state = MagicMock()
    with patch("strix.core.hooks.get_global_report_state", return_value=report_state):
        history = 2
        for cost in (7.0, 8.5, 9.5, 9.7, 9.9):
            report_state.get_total_llm_cost.return_value = cost
            items = await _request(hooks, ctx, requests=1, history=history)
            history += 2
        assert len(_notices(items)) == 5

        hooks.set_max_budget_usd(20.0)
        report_state.get_total_llm_cost.return_value = 12.0  # 60% of the new limit
        quiet = await _request(hooks, ctx, requests=1, history=history)
        assert len(_notices(quiet)) == 5

        report_state.get_total_llm_cost.return_value = 14.5  # 72%: a band of the new limit
        extended = await _request(hooks, ctx, requests=1, history=history + 2)

    assert extended[: len(quiet)] == quiet
    assert len(_notices(extended)) == 6
    assert _notices(extended)[-1].startswith("[NOTICE] Scan cost budget: $14.50/$20.00")


@pytest.mark.asyncio
async def test_budget_and_turn_notices_pin_independently() -> None:
    hooks = ReportUsageHooks(model="test-model", max_budget_usd=10.0, max_turns=100)
    ctx = _make_warn_context(requests=0)
    state = _make_report_state(1.0)
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        first = await _request(hooks, ctx, requests=69, history=2)
        assert [n.split(":")[0] for n in _notices(first)] == ["[NOTICE] Turn budget"]

        state.get_total_llm_cost.return_value = 7.5
        second = await _request(hooks, ctx, requests=70, history=4)
        assert [n.split(":")[0] for n in _notices(second)] == [
            "[NOTICE] Turn budget",
            "[NOTICE] Scan cost budget",
        ]

        # Cost climbs within its band, turns cross into the next: only a turn notice.
        state.get_total_llm_cost.return_value = 8.0
        third = await _request(hooks, ctx, requests=84, history=6)
        assert [n.split(":")[0] for n in _notices(third)] == [
            "[NOTICE] Turn budget",
            "[NOTICE] Scan cost budget",
            "[URGENT] Turn budget",
        ]

        state.get_total_llm_cost.return_value = 8.6
        fourth = await _request(hooks, ctx, requests=85, history=8)
        assert _notices(fourth)[-1].startswith("[URGENT] Scan cost budget")
        assert len(_notices(fourth)) == 4

    assert second[: len(first)] == first
    assert third[: len(second)] == second
    assert fourth[: len(third)] == third


@pytest.mark.asyncio
@pytest.mark.parametrize("parent_id", [None, "root-1"])
async def test_late_turn_bands_repeat_the_critical_directive(parent_id: str | None) -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    ctx = _make_warn_context(requests=0, parent_id=parent_id)
    items: list[Any] = []
    for step, requests in enumerate((94, 96, 98)):
        items = await _request(hooks, ctx, requests=requests, history=2 + 2 * step)

    notices = _notices(items)
    assert len(notices) == 3
    assert len(set(notices)) == 3
    for notice in notices:
        assert notice.startswith("[CRITICAL]")
        assert "STOP" in notice


@pytest.mark.asyncio
async def test_root_budget_has_late_bands_and_subagent_budget_does_not() -> None:
    hooks = _make_hooks(10.0)
    state = _make_report_state(9.8)
    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        root_ctx = _make_warn_context(requests=0)
        root = await _request(hooks, root_ctx, requests=1, history=1)
        sub_ctx = _make_warn_context(requests=0, parent_id="root-1")
        sub = await _request(hooks, sub_ctx, requests=1, history=1)

    (root_notice,) = _notices(root)
    (sub_notice,) = _notices(sub)
    assert sub_notice.startswith("[CRITICAL]")
    assert root_notice.startswith("[CRITICAL]")
    assert "$9.80/$10.00" in root_notice
    assert "STOP" in root_notice
    # 98% is the root's fourth band; the sub-agent's bands end at 85%.
    assert "budget:10.00:3" in root_ctx.context["_strix_shown_notices"]
    assert sub_ctx.context["_strix_shown_notices"] == {"budget:10.00:2"}


@pytest.mark.asyncio
async def test_subagent_does_not_inherit_its_parents_pinned_notices() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    parent = _make_warn_context(requests=0, agent_id="root")
    await _request(hooks, parent, requests=69, history=3)

    # A sub-agent's context starts as a shallow copy of its parent's.
    child = _make_warn_context(requests=0, parent_id="root", agent_id="child")
    child.context = {**parent.context, "agent_id": "child", "parent_id": "root"}
    assert _notices(await _request(hooks, child, requests=0, history=5)) == []
    announced = await _request(hooks, child, requests=69, history=7)
    assert len(_notices(announced)) == 1

    again = await _request(hooks, parent, requests=70, history=5)
    assert len(_notices(again)) == 1
    assert again[3]["content"].startswith("[NOTICE] Turn budget: 70/100")


class _NotADict:
    """A run context that is not a dict: nowhere to remember what was shown."""

    def get(self, _key: str, default: Any = None) -> Any:
        return default

    def __setitem__(self, key: str, value: Any) -> None:
        pass


@pytest.mark.asyncio
async def test_notice_falls_back_to_plain_append_without_a_dict_context() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    ctx = _make_warn_context(requests=0)
    ctx.context = _NotADict()
    for requests in (69, 70):
        items = await _request(hooks, ctx, requests=requests, history=2)
        assert len(_notices(items)) == 1
