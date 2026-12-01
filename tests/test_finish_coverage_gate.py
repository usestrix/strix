"""finish_scan confronts the root agent with the coverage the runtime can see."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool_context import ToolContext

from strix.agents.factory import lifecycle_tool_completed
from strix.core.agents import AgentCoordinator
from strix.report.state import ReportState, set_global_report_state
from strix.tools.agents_graph.tools import agent_finish
from strix.tools.coverage.tools import (
    _record_impl,
    _update_impl,
    hydrate_coverage_from_disk,
)
from strix.tools.finish.tool import _coverage_summary, finish_scan


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


_GRAPH = {
    "statuses": {"agent-1": "completed"},
    "names": {"agent-1": "injection-tester"},
    "metadata": {"agent-1": {"skills": ["sql_injection", "xss"]}},
}


@pytest.fixture(autouse=True)
def _empty_ledger(tmp_path: Path) -> None:
    hydrate_coverage_from_disk(tmp_path)


def _record(risk_area: str) -> None:
    _record_impl(
        surface="POST /api/orders/{id}",
        risk_area=risk_area,
        outcome="no_issue_found",
        evidence="Parameters fuzzed; no anomalies.",
        agent_id="agent-1",
        agent_name="injection-tester",
    )


def test_unrecorded_risk_class_is_reported_back_to_the_root_agent() -> None:
    _record("SQL injection")

    summary = _coverage_summary(_GRAPH)

    assert summary["coverage_recorded"] == 1
    assert len(summary["coverage_gaps"]) == 1
    assert "xss" in summary["coverage_gaps"][0]
    assert "unexamined" in summary["coverage_gap_warning"]


def test_fully_accounted_coverage_raises_no_gap_warning() -> None:
    _record("SQL injection")
    _record("cross-site scripting")

    summary = _coverage_summary(_GRAPH)

    assert "coverage_gaps" not in summary
    assert "coverage_gap_warning" not in summary


def test_an_empty_ledger_still_warns_first() -> None:
    summary = _coverage_summary(_GRAPH)

    assert summary["coverage_recorded"] == 0
    assert "No coverage was recorded" in summary["coverage_warning"]


# --- agent_finish & finish_scan coverage gates -----------------------------------


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="coverage-gate-test")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


async def _invoke_agent_finish(
    coordinator: AgentCoordinator,
    agent_id: str,
    *,
    parent_id: str | None = "root",
    coverage_tools: bool | None = True,
    context: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    context = context if context is not None else {}
    context.update({"coordinator": coordinator, "agent_id": agent_id, "parent_id": parent_id})
    if coverage_tools is not None:
        context["coverage_tools"] = coverage_tools
    ctx = ToolContext(
        context=context,
        tool_name="agent_finish",
        tool_call_id="call-af",
        tool_arguments="{}",
    )
    raw: str = await agent_finish.on_invoke_tool(ctx, json.dumps({"result_summary": "tested"}))
    return raw, cast("dict[str, Any]", json.loads(raw))


async def _invoke_finish_scan(
    coordinator: AgentCoordinator,
    agent_id: str = "root",
    *,
    coverage_tools: bool | None = True,
    context: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    context = context if context is not None else {}
    context.update({"coordinator": coordinator, "agent_id": agent_id, "parent_id": None})
    if coverage_tools is not None:
        context["coverage_tools"] = coverage_tools
    ctx = ToolContext(
        context=context,
        tool_name="finish_scan",
        tool_call_id="call-fs",
        tool_arguments="{}",
    )
    fields = ("executive_summary", "methodology", "technical_analysis", "recommendations")
    raw: str = await finish_scan.on_invoke_tool(ctx, json.dumps(dict.fromkeys(fields, "final")))
    return raw, cast("dict[str, Any]", json.loads(raw))


async def _setup_coordinator(*, child_skills: list[str] | None = None) -> AgentCoordinator:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    await coordinator.register(
        "child", "Authz Specialist", parent_id="root", skills=list(child_skills or [])
    )
    await coordinator.attach_runtime("root", resumable=False)
    await coordinator.attach_runtime("child", resumable=False)
    return coordinator


@pytest.mark.asyncio
async def test_agent_finish_blocks_subagent_with_no_coverage_then_allows_after_recording() -> None:
    coordinator = await _setup_coordinator(child_skills=["agent_browser"])

    raw, blocked = await _invoke_agent_finish(coordinator, "child", coverage_tools=True)

    assert blocked["success"] is False
    assert blocked["agent_completed"] is False
    assert "record_coverage" in blocked["error"]
    assert lifecycle_tool_completed("agent_finish", raw) is False
    assert coordinator.statuses["child"] != "completed"
    assert coordinator.runtimes["root"].mailbox == []

    _record_impl(
        surface="GET /api/me",
        risk_area="authentication",
        outcome="no_issue_found",
        evidence="Verified session check.",
        agent_id="child",
        agent_name="Authz Specialist",
    )

    raw_ok, ok = await _invoke_agent_finish(coordinator, "child", coverage_tools=True)

    assert ok["success"] is True
    assert ok["agent_completed"] is True
    assert lifecycle_tool_completed("agent_finish", raw_ok) is True
    assert coordinator.statuses["child"] == "completed"
    assert len(coordinator.runtimes["root"].mailbox) == 1


@pytest.mark.asyncio
async def test_agent_finish_blocks_when_assigned_risk_skill_is_unrecorded() -> None:
    coordinator = await _setup_coordinator(
        child_skills=["idor", "broken_function_level_authorization"]
    )
    _record_impl(
        surface="GET /api/cards/{id}",
        risk_area="IDOR",
        outcome="no_issue_found",
        evidence="Tested neighboring ids.",
        agent_id="child",
        agent_name="Authz Specialist",
    )

    raw, blocked = await _invoke_agent_finish(coordinator, "child", coverage_tools=True)

    assert blocked["success"] is False
    assert blocked["agent_completed"] is False
    assert blocked["missing_risk_areas"] == ["broken function level authorization"]
    assert lifecycle_tool_completed("agent_finish", raw) is False
    assert coordinator.statuses["child"] != "completed"

    _record_impl(
        surface="POST /api/admin/roles",
        risk_area="broken function level authorization",
        outcome="no_issue_found",
        evidence="Admin endpoints returned 403 for standard user.",
        agent_id="child",
        agent_name="Authz Specialist",
    )

    raw_ok, ok = await _invoke_agent_finish(coordinator, "child", coverage_tools=True)

    assert ok["success"] is True
    assert ok["agent_completed"] is True
    assert lifecycle_tool_completed("agent_finish", raw_ok) is True


@pytest.mark.asyncio
async def test_agent_finish_accepts_subagent_that_updated_existing_coverage() -> None:
    coordinator = await _setup_coordinator(child_skills=["idor"])
    created = _record_impl(
        surface="GET /api/orders/{id}",
        risk_area="IDOR",
        outcome="needs_follow_up",
        evidence="Need second account.",
        agent_id="root",
        agent_name="Root Agent",
    )
    _update_impl(
        entry_id=created["entry_id"],
        outcome="no_issue_found",
        evidence="Retested with second account; 403 returned.",
        agent_id="child",
        agent_name="Authz Specialist",
    )

    _, ok = await _invoke_agent_finish(coordinator, "child", coverage_tools=True)

    assert ok["success"] is True
    assert ok["agent_completed"] is True


@pytest.mark.asyncio
async def test_agent_finish_skips_coverage_gate_when_coverage_tools_disabled() -> None:
    coordinator = await _setup_coordinator(child_skills=["business_logic", "mass_assignment"])

    _, ok = await _invoke_agent_finish(coordinator, "child", coverage_tools=False)

    assert ok["success"] is True
    assert ok["agent_completed"] is True


@pytest.mark.asyncio
async def test_agent_finish_bypasses_coverage_gate_after_reserve_stop() -> None:
    coordinator = await _setup_coordinator(child_skills=["business_logic"])
    await coordinator.claim_reserve_notification()

    _, ok = await _invoke_agent_finish(coordinator, "child", coverage_tools=True)

    assert ok["success"] is True
    assert ok["agent_completed"] is True


@pytest.mark.asyncio
async def test_finish_scan_blocks_unrecorded_risk_skills_then_allows_after_root_records(
    report_state: ReportState,
) -> None:
    coordinator = await _setup_coordinator(child_skills=["business_logic", "mass_assignment"])
    await coordinator.set_status("child", "stopped")
    _record_impl(
        surface="POST /api/payments/quote",
        risk_area="amount/fee tampering",
        outcome="no_issue_found",
        evidence="Server recomputed fees.",
        agent_id="child",
        agent_name="Authz Specialist",
    )

    raw, blocked = await _invoke_finish_scan(coordinator, coverage_tools=True)

    assert blocked["success"] is False
    assert blocked["scan_completed"] is False
    assert blocked["missing_risk_areas"] == ["business logic", "mass assignment"]
    assert lifecycle_tool_completed("finish_scan", raw) is False
    assert coordinator.statuses["root"] != "completed"
    assert not report_state.scan_results

    _record_impl(
        surface="POST /api/payments/quote",
        risk_area="business logic",
        outcome="no_issue_found",
        evidence="Child verified server-side fee and rate recalculation.",
        agent_id="root",
        agent_name="Root Agent",
    )
    _record_impl(
        surface="POST /api/payments/quote",
        risk_area="mass assignment",
        outcome="no_issue_found",
        evidence="Client-supplied fee and commission fields were ignored.",
        agent_id="root",
        agent_name="Root Agent",
    )

    raw_ok, ok = await _invoke_finish_scan(coordinator, coverage_tools=True)

    assert ok["success"] is True
    assert ok["scan_completed"] is True
    assert lifecycle_tool_completed("finish_scan", raw_ok) is True
    assert report_state.scan_results
    assert coordinator.statuses["root"] == "completed"
    assert report_state.scan_results is not None
    assert report_state.scan_results["executive_summary"] == "final"


@pytest.mark.asyncio
async def test_finish_scan_blocks_empty_ledger_when_coverage_tools_enabled(
    report_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)

    raw, blocked = await _invoke_finish_scan(coordinator, coverage_tools=True)

    assert blocked["success"] is False
    assert blocked["scan_completed"] is False
    assert blocked["coverage_recorded"] == 0
    assert lifecycle_tool_completed("finish_scan", raw) is False
    assert not report_state.scan_results

    _record_impl(
        surface="https://example.test",
        risk_area="reconnaissance",
        outcome="no_issue_found",
        evidence="Single-agent review found no exposed endpoints.",
        agent_id="root",
        agent_name="Root Agent",
    )

    _, ok = await _invoke_finish_scan(coordinator, coverage_tools=True)

    assert ok["success"] is True
    assert ok["scan_completed"] is True


@pytest.mark.asyncio
async def test_finish_scan_skips_coverage_gate_when_coverage_tools_disabled(
    report_state: ReportState,
) -> None:
    coordinator = await _setup_coordinator(child_skills=["semantic_confusion"])
    await coordinator.set_status("child", "completed")

    _, ok = await _invoke_finish_scan(coordinator, coverage_tools=False)

    assert ok["success"] is True
    assert ok["scan_completed"] is True
    assert report_state.scan_results is not None
    assert report_state.scan_results["executive_summary"] == "final"


@pytest.mark.asyncio
async def test_finish_scan_bypasses_coverage_gate_after_reserve_stop(
    report_state: ReportState,
) -> None:
    coordinator = await _setup_coordinator(child_skills=["information_disclosure"])
    await coordinator.set_status("child", "stopped")
    await coordinator.claim_reserve_notification()

    _, ok = await _invoke_finish_scan(coordinator, coverage_tools=True)

    assert ok["success"] is True
    assert ok["scan_completed"] is True
    assert report_state.scan_results is not None
    assert report_state.scan_results["executive_summary"] == "final"


@pytest.mark.asyncio
async def test_agent_finish_coverage_gate_refuses_only_once() -> None:
    # An agent that cannot record coverage must not loop to its turn limit:
    # the same agent's second finish call goes through.
    coordinator = await _setup_coordinator(child_skills=["agent_browser"])
    context: dict[str, Any] = {}

    _, blocked = await _invoke_agent_finish(coordinator, "child", context=context)
    raw_ok, ok = await _invoke_agent_finish(coordinator, "child", context=context)

    assert blocked["agent_completed"] is False
    assert ok["agent_completed"] is True
    assert lifecycle_tool_completed("agent_finish", raw_ok) is True


@pytest.mark.asyncio
async def test_finish_scan_coverage_gate_refuses_only_once(report_state: ReportState) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    context: dict[str, Any] = {}

    _, blocked = await _invoke_finish_scan(coordinator, context=context)
    raw_ok, ok = await _invoke_finish_scan(coordinator, context=context)

    assert blocked["scan_completed"] is False
    assert ok["scan_completed"] is True
    assert lifecycle_tool_completed("finish_scan", raw_ok) is True
    assert report_state.scan_results
