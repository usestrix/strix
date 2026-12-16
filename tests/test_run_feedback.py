"""Scan-flow fixes from reviewing a full authenticated run.

- auth profile URLs reach a host-local target from the sandbox,
- finish_scan points at open follow-up rows once before finishing,
- report filing reminds the agent to record what a finding hands over.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.agents.prompt import render_system_prompt
from strix.core.agents import AgentCoordinator
from strix.core.auth_profiles import AuthProfile
from strix.interface.utils import rewrite_localhost_auth_profiles, rewrite_localhost_url
from strix.report.state import ReportState, set_global_report_state
from strix.skills import get_all_skill_names
from strix.tools.coverage.baseline import (
    BASELINE_AGENT_NAME,
    BASELINE_CHECKS,
    seed_baseline_coverage,
)
from strix.tools.coverage.tools import (
    _record_impl,
    _update_impl,
    get_coverage_entries,
    hydrate_coverage_from_disk,
)
from strix.tools.finish import tool as finish_tool
from strix.tools.reporting.tool import _grants_hint


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


_GATEWAY = "host.docker.internal"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://localhost:3000/#/login", "http://host.docker.internal:3000/#/login"),
        ("http://127.0.0.1:8080/api/me?x=1", "http://host.docker.internal:8080/api/me?x=1"),
        ("https://[::1]/login", "https://host.docker.internal/login"),
        ("https://app.example.test/login", "https://app.example.test/login"),
        ("", ""),
    ],
)
def test_localhost_urls_are_rewritten_to_the_host_gateway(url: str, expected: str) -> None:
    assert rewrite_localhost_url(url, _GATEWAY) == expected


def test_auth_profiles_get_the_same_rewrite_as_targets() -> None:
    profile = AuthProfile(
        name="shop",
        username="qa@example.test",
        password_env="STRIX_TEST_SHOP_PW",  # noqa: S106 - env var name, not a secret
        login_url="http://localhost:3000/#/login",
        session_check_url="http://localhost:3000/rest/user/whoami",
    )
    (rewritten,) = rewrite_localhost_auth_profiles([profile], _GATEWAY)
    assert rewritten.login_url == "http://host.docker.internal:3000/#/login"
    assert rewritten.session_check_url == "http://host.docker.internal:3000/rest/user/whoami"
    assert profile.login_url == "http://localhost:3000/#/login"


@pytest.fixture
def _ledgers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)
    hydrate_coverage_from_disk(tmp_path)
    set_global_report_state(ReportState(run_name="follow-up-run"))
    finish_tool._FOLLOW_UP_REMINDED.clear()
    yield
    finish_tool._FOLLOW_UP_REMINDED.clear()
    set_global_report_state(None)


def _record(outcome: str, risk_area: str) -> None:
    _record_impl(
        surface="GET /api/orders/{id}",
        risk_area=risk_area,
        outcome=outcome,
        evidence="Recorded by the test.",
        agent_id="agent-1",
        agent_name="authz-tester",
    )


async def _finish(coordinator: AgentCoordinator) -> dict[str, Any]:
    ctx: ToolContext[Any] = ToolContext(
        context={"coordinator": coordinator, "agent_id": "root", "parent_id": None},
        tool_name="finish_scan",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    fields = ("executive_summary", "methodology", "technical_analysis", "recommendations")
    raw = await finish_tool.finish_scan.on_invoke_tool(ctx, json.dumps(dict.fromkeys(fields, "x")))
    parsed: dict[str, Any] = json.loads(raw)
    return parsed


@pytest.mark.usefixtures("_ledgers")
async def test_finish_scan_points_at_open_follow_ups_once() -> None:
    _record("needs_follow_up", "access survives revocation")
    _record("no_issue_found", "read another user's object")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    first = await _finish(coordinator)
    assert first["scan_completed"] is False
    assert [row["risk_area"] for row in first["open_follow_ups"]] == ["access survives revocation"]
    assert first["open_follow_ups"][0]["entry_id"]

    second = await _finish(coordinator)
    assert second["scan_completed"] is True
    assert second["unresolved_surfaces"][0]["risk_area"] == "access survives revocation"


@pytest.mark.usefixtures("_ledgers")
async def test_finish_scan_without_open_rows_finishes_at_once() -> None:
    _record("no_issue_found", "read another user's object")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    assert (await _finish(coordinator))["scan_completed"] is True


@pytest.mark.usefixtures("_ledgers")
async def test_finish_scan_skips_the_reminder_after_the_budget_reserve() -> None:
    _record("needs_follow_up", "access survives revocation")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.claim_reserve_notification()

    assert (await _finish(coordinator))["scan_completed"] is True


@pytest.mark.parametrize(
    ("cwe", "title"),
    [
        ("CWE-347", "JWT signature not verified"),
        ("CWE-915", "Role set on sign-up"),
        ("CWE-89", "SQL injection authentication bypass in login"),
        (None, "Session token leaked in referer"),
    ],
)
def test_enabling_findings_without_grants_get_a_hint(cwe: str | None, title: str) -> None:
    hint = _grants_hint(cwe, title, [])
    assert hint is not None
    assert "session_of_role" in hint
    assert "diff_replay" in hint


def test_no_hint_when_grants_exist_or_the_finding_enables_nothing() -> None:
    granted = [{"capability": "credential", "note": "reset token"}]
    assert _grants_hint("CWE-347", "JWT signature not verified", granted) is None
    assert _grants_hint("CWE-693", "Missing Content-Security-Policy header", []) is None


@pytest.mark.parametrize(
    "title", ["Cross-Site Request Forgery on profile form", "Memory leak in image resizer"]
)
def test_hint_regex_skips_unrelated_titles(title: str) -> None:
    assert _grants_hint("CWE-352", title, []) is None


_TARGETS = [
    {"type": "web_application", "details": {"target_url": "http://host.docker.internal:3000"}},
    {"type": "web_application", "details": {"target_url": "http://host.docker.internal:3000"}},
    {"type": "repository", "details": {"target_repo": "https://github.com/example/app"}},
]


@pytest.mark.usefixtures("_ledgers")
def test_baseline_rows_are_seeded_once_per_web_target() -> None:
    assert seed_baseline_coverage(_TARGETS, "deep") == len(BASELINE_CHECKS)
    # A resumed run, or a second call, adds nothing.
    assert seed_baseline_coverage(_TARGETS, "deep") == 0

    rows = get_coverage_entries()
    assert {row["surface"] for row in rows} == {"http://host.docker.internal:3000"}
    assert {row["outcome"] for row in rows} == {"needs_follow_up"}
    assert all(row["agent_name"] == BASELINE_AGENT_NAME for row in rows)
    assert any("open redirect" in row["risk_area"] for row in rows)


@pytest.mark.usefixtures("_ledgers")
def test_quick_and_diff_scoped_scans_get_no_baseline() -> None:
    assert seed_baseline_coverage(_TARGETS, "quick") == 0
    assert seed_baseline_coverage(_TARGETS, "deep", diff_scoped=True) == 0
    assert get_coverage_entries() == []


@pytest.mark.usefixtures("_ledgers")
def test_any_agent_can_close_a_baseline_row() -> None:
    seed_baseline_coverage(_TARGETS[:1], "deep")
    row = get_coverage_entries()[0]

    result = _update_impl(
        entry_id=row["entry_id"],
        outcome="no_issue_found",
        evidence="dirsearch and katana run; nothing beyond the known routes.",
        agent_id="agent-7",
        agent_name="recon",
    )

    assert result["success"] is True
    assert get_coverage_entries()[0]["outcome"] == "no_issue_found"


@pytest.mark.usefixtures("_ledgers")
async def test_open_baseline_rows_hold_back_finish_scan_once() -> None:
    seed_baseline_coverage(_TARGETS[:1], "standard")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    first = await _finish(coordinator)
    assert first["scan_completed"] is False
    assert len(first["open_follow_ups"]) == len(BASELINE_CHECKS)


def test_baseline_and_exploitation_guidance_in_prompts() -> None:
    root = render_system_prompt(is_root=True)
    child = render_system_prompt(is_root=False)
    assert "BASELINE CHECKS (root agent)" in root
    assert "BASELINE CHECKS" not in child
    for prompt in (root, child):
        assert "EXPLOIT A CONFIRMED FINDING TO ITS REAL EXTENT" in prompt
        assert "USE THE SANDBOX'S TOOLS FOR BREADTH" in prompt


def test_baseline_covers_file_metadata_and_ai_features() -> None:
    areas = {area for area, _ in BASELINE_CHECKS}
    assert {"baseline: files and metadata", "baseline: AI and chatbot features"} <= areas
    how = dict(BASELINE_CHECKS)
    assert "gitleaks" in how["baseline: client-side code"]
    assert "exiftool" in how["baseline: files and metadata"]
    # The chatbot row names skills by file; a renamed skill must not go stale here.
    skills = get_all_skill_names()
    for name in ("llm_applications", "llm_prompt_injection"):
        assert name in how["baseline: AI and chatbot features"]
        assert name in skills


class _StubStream:
    cancelled: str | None = None

    def cancel(self, mode: str) -> None:
        self.cancelled = mode


@pytest.mark.usefixtures("_ledgers")
async def test_finish_scan_waits_for_a_stopped_agent_still_in_its_turn() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "cracker", parent_id="root")
    stream = _StubStream()
    await coordinator.attach_stream("child", stream)
    await coordinator.request_stop("child")
    assert stream.cancelled == "after_turn"
    coordinator.note_tool_start("child", "exec_command")

    refused = await _finish(coordinator)

    assert refused["scan_completed"] is False
    (agent,) = refused["active_agents"]
    assert agent["status"] == "stopping"
    assert agent["activity"].startswith("running exec_command for ")

    await coordinator.detach_stream("child", stream)  # its turn ended
    assert (await _finish(coordinator))["scan_completed"] is True


@pytest.mark.usefixtures("_ledgers")
async def test_finish_scan_hands_over_unread_reports_first() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.send(
        "root", {"from": "child", "content": "Cracked nothing in 7M candidates."}, interrupt=False
    )

    refused = await _finish(coordinator)

    assert refused["scan_completed"] is False
    assert "1 message(s)" in refused["error"]
    assert refused["messages"]
    assert (await _finish(coordinator))["scan_completed"] is True


def test_activity_says_how_long_a_tool_has_been_running() -> None:
    coordinator = AgentCoordinator()
    assert coordinator.describe_activity("a") == "no tool call yet"
    coordinator.note_tool_start("a", "exec_command")
    tool, started, _ = coordinator.tool_activity["a"]
    coordinator.tool_activity["a"] = (tool, started - 372, None)
    assert coordinator.describe_activity("a") == "running exec_command for 6m12s"
    coordinator.note_tool_end("a", "exec_command")
    assert coordinator.describe_activity("a").startswith("last tool exec_command ended ")


@pytest.mark.usefixtures("_ledgers")
def test_open_row_restated_in_other_words_points_at_the_existing_row() -> None:
    first = _record_impl(
        surface="/ftp/incident-support.kdbx",
        risk_area="Weak KeePass master password",
        outcome="needs_follow_up",
        evidence="Downloaded; cracking not finished.",
        agent_id="agent-1",
        agent_name="cracker",
    )
    again = _record_impl(
        surface="GET /ftp/incident-support.kdbx",
        risk_area="Weak password on /ftp/incident-support.kdbx KeePass database",
        outcome="needs_follow_up",
        evidence="Same file.",
        agent_id="agent-2",
        agent_name="root",
        near_duplicates=True,
    )
    assert again["success"] is False
    assert again["existing_entry_id"] == first["entry_id"]


@pytest.mark.usefixtures("_ledgers")
def test_different_methods_and_closed_rows_are_not_near_duplicates() -> None:
    for surface, outcome in (
        ("GET /api/users/1", "needs_follow_up"),
        ("/api/cart", "no_issue_found"),
    ):
        _record_impl(
            surface=surface,
            risk_area="stored XSS in comment field",
            outcome=outcome,
            evidence="Recorded by the test.",
            agent_id="agent-1",
            agent_name="xss",
        )
    for surface in ("PUT /api/users/1", "/api/cart/"):
        result = _record_impl(
            surface=surface,
            risk_area="stored cross-site scripting XSS comment field",
            outcome="needs_follow_up",
            evidence="Recorded by the test.",
            agent_id="agent-2",
            agent_name="xss-2",
            near_duplicates=True,
        )
        assert result["success"] is True, surface


@pytest.mark.usefixtures("_ledgers")
def test_restating_an_open_row_keeps_the_owners_evidence() -> None:
    _record("needs_follow_up", "weak archive password")
    row = get_coverage_entries()[0]
    _update_impl(
        entry_id=row["entry_id"],
        outcome="needs_follow_up",
        evidence="Timed out before testing.",
        agent_id="root",
        agent_name="strix",
    )
    evidence = get_coverage_entries()[0]["evidence"]
    assert evidence.startswith("Recorded by the test.")
    assert "Update from strix: Timed out before testing." in evidence


@pytest.mark.usefixtures("_ledgers")
async def test_unread_messages_do_not_hold_back_a_budget_stopped_finish() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.send("root", {"from": "system", "content": "Budget reserve hit."})
    coordinator._reserve_stopped = True

    assert (await _finish(coordinator))["scan_completed"] is True


@pytest.mark.usefixtures("_ledgers")
def test_the_rows_owner_still_replaces_its_own_evidence() -> None:
    _record("needs_follow_up", "weak archive password")
    entry_id = get_coverage_entries()[0]["entry_id"]
    for agent_id, name, text in (
        ("root", "strix", "Root note."),
        ("agent-1", "authz-tester", "Owner retried with a longer list; still open."),
    ):
        _update_impl(
            entry_id=entry_id,
            outcome="needs_follow_up",
            evidence=text,
            agent_id=agent_id,
            agent_name=name,
        )
    assert get_coverage_entries()[0]["evidence"] == "Owner retried with a longer list; still open."


def test_baseline_rows_name_existing_skills_for_api_and_authorization() -> None:
    how = dict(BASELINE_CHECKS)
    skills = get_all_skill_names()
    for area, names in {
        "baseline: API discovery": ("api_spec_testing", "graphql"),
        "baseline: authorization across users and roles": (
            "idor",
            "broken_function_level_authorization",
        ),
    }.items():
        for name in names:
            assert name in how[area]
            assert name in skills


def test_baseline_rows_are_seeded_once_per_origin() -> None:
    targets = [
        {"type": "web_application", "details": {"target_url": "https://shop.example.com/"}},
        {"type": "web_application", "details": {"target_url": "https://SHOP.example.com/admin"}},
        {"type": "web_application", "details": {"target_url": "https://shop.example.com:443/x"}},
        {"type": "web_application", "details": {"target_url": "https://api.example.com"}},
    ]

    assert seed_baseline_coverage(targets, "standard") == 2 * len(BASELINE_CHECKS)
