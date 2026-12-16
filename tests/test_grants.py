"""Tests for ``grants``: what a confirmed finding gives the attacker."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from strix.report.attack_chains import build_attack_chain_document, render_attack_chains_markdown
from strix.report.cvss_rating import set_cvss_version
from strix.report.state import ReportState, set_global_report_state
from strix.report.writer import render_vulnerability_md
from strix.tools.chaining.capabilities import (
    MAX_ARTIFACTS,
    MAX_GRANTS,
    describe,
    merge_grants,
    normalize_grants,
    unreferenced_request_ids,
)
from strix.tools.reporting.tool import _do_create, _do_list_reports, _do_update


if TYPE_CHECKING:
    from pathlib import Path


_CVSS = {
    "attack_vector": "N",
    "attack_complexity": "L",
    "privileges_required": "N",
    "user_interaction": "N",
    "scope": "U",
    "confidentiality": "H",
    "integrity": "H",
    "availability": "N",
}

_ADMIN = {"capability": "session_of_role", "role": "admin", "request_id": "1088"}

_RATIONALE_31 = {
    "AV": "network",
    "AC": "low",
    "PR": "none",
    "UI": "none",
    "S": "unchanged",
    "C": "read",
    "I": "write",
    "A": "none",
}


@pytest.fixture(autouse=True)
def _rate_with_cvss31() -> None:
    """These tests rate findings with CVSS 3.1 ``cvss_breakdown``."""
    set_cvss_version("3.1")


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="grants-run")
    set_global_report_state(state)
    return state


async def _file(**overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "title": "Password reset token leaks in response",
        "description": "POST /reset returns the token for any account.",
        "impact": "Account takeover of any user, including admins.",
        "target": "https://app.example.com",
        "technical_analysis": "The handler serializes the token row.",
        "poc_description": "1. POST /reset for the admin email 2. read token",
        "poc_script_code": "POST /reset {email: admin@example.com}",
        "remediation_steps": "Never return the token.",
        "evidence": "Response body carries reset_token.",
        "assumptions": "Admin email is known.",
        "counterevidence": "None observed.",
        "confidence": "high",
        "severity_change_conditions": "None.",
        "fix_effort": "low",
        "cvss_breakdown": _CVSS,
        "cvss_rationale": _RATIONALE_31,
        "endpoint": "/reset",
        "method": "POST",
        "cve": None,
        "cwe": "CWE-640",
        "code_locations": None,
        "http_exchange_ids": ["1042", "1088"],
    }
    fields.update(overrides)
    return await _do_create(**fields)


# --- capabilities -----------------------------------------------------------


def test_absent_grants_are_not_an_error() -> None:
    assert normalize_grants(None) == (None, [])


def test_session_of_role_defaults_role_and_needs_request_id() -> None:
    grants, errors = normalize_grants([{"capability": "session_of_role", "request_id": "7"}])
    assert errors == []
    assert grants == [{"capability": "session_of_role", "role": "user", "request_id": "7"}]

    grants, errors = normalize_grants([{"capability": "session_of_role", "role": "admin"}])
    assert grants is None
    assert any("request_id is required" in e for e in errors)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("credential", "must be a list"),
        (["credential"], "must be an object"),
        ([{"capability": "god_mode"}], "capability must be one of"),
        ([{"capability": "credential", "role": "admin"}], "role only applies"),
        ([{"capability": "session_of_role", "role": "Admin!", "request_id": "1"}], "short slug"),
        ([{"capability": "credential", "request_id": "abc"}], "numeric proxy request id"),
        ([{"capability": "identifiers_leaked", "artifacts": "a@b.c"}], "must be a list"),
        (
            [{"capability": "identifiers_leaked", "artifacts": ["x" * 121]}],
            "at most 120 chars",
        ),
        (
            [{"capability": "identifiers_leaked", "artifacts": [str(i) for i in range(11)]}],
            f"at most {MAX_ARTIFACTS} values",
        ),
    ],
)
def test_invalid_grants_are_rejected(raw: Any, expected: str) -> None:
    grants, errors = normalize_grants(raw)
    assert grants is None
    assert any(expected in e for e in errors), errors


def test_secret_values_never_stored_but_ids_are() -> None:
    jwt_like = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.Xk3"
    grants, errors = normalize_grants([{"capability": "credential", "artifacts": [jwt_like]}])
    assert grants is None
    assert any("must not contain secret values" in e for e in errors)

    ids = [
        "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
        "507f1f77bcf86cd799439011",
        "alice@example.com",
        "4711",
    ]
    grants, errors = normalize_grants([{"capability": "identifiers_leaked", "artifacts": ids}])
    assert errors == []
    assert grants is not None
    assert grants[0]["artifacts"] == ids


def test_duplicates_collapse_and_count_is_capped() -> None:
    grants, errors = normalize_grants(
        [
            {"capability": "credential", "note": "old"},
            {"capability": "credential", "note": "  new\n note "},
            {"capability": "session_of_role", "role": "admin", "request_id": "1"},
            {"capability": "session_of_role", "role": "user", "request_id": "2"},
        ]
    )
    assert errors == []
    assert grants is not None
    assert len(grants) == 3
    assert grants[0]["note"] == "new note"

    every = [
        {"capability": c}
        for c in (
            "identifiers_leaked",
            "credential",
            "cross_user_write",
            "client_script",
            "file_read",
            "ssrf_internal",
        )
    ]
    assert len(every) > MAX_GRANTS
    grants, errors = normalize_grants(every)
    assert grants is None
    assert any(f"at most {MAX_GRANTS}" in e for e in errors)


def test_merge_describe_and_unreferenced_ids() -> None:
    old = [{"capability": "credential", "note": "old"}, _ADMIN]
    new = [{"capability": "credential", "note": "new"}]
    merged = merge_grants(old, new)
    assert {"capability": "credential", "note": "new"} in merged
    assert _ADMIN in merged
    assert len(merged) == 2

    # Most recently granted last, so the cap keeps the newest.
    assert describe(merged) == "session_of_role (admin), credential"
    assert describe("garbage") == ""
    assert describe([{"capability": 3}, "x", {"capability": "file_read"}]) == "file_read"

    assert unreferenced_request_ids([_ADMIN], ["1042"]) == ["1088"]
    assert unreferenced_request_ids([_ADMIN], ["1088"]) == []


@pytest.mark.parametrize(
    "secret",
    [
        "d41d8cd98f00b204e9800998ecf8427e",
        "admin:Sup3rS3cret@db.internal",
        "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
    ],
)
def test_secret_heuristic_catches_hashes_and_userinfo(secret: str) -> None:
    grants, errors = normalize_grants([{"capability": "credential", "artifacts": [secret]}])
    assert grants is None
    assert errors


def test_note_and_non_string_artifacts_are_checked() -> None:
    grants, errors = normalize_grants(
        [{"capability": "credential", "note": "token is d41d8cd98f00b204e9800998ecf8427e"}]
    )
    assert grants is None
    assert any("note must not contain secret" in e for e in errors)

    grants, errors = normalize_grants(
        [{"capability": "identifiers_leaked", "artifacts": [{"id": 1}]}]
    )
    assert grants is None
    assert any("(strings)" in e for e in errors)

    grants, errors = normalize_grants([{"capability": "identifiers_leaked", "artifacts": [42]}])
    assert errors == []
    assert grants == [{"capability": "identifiers_leaked", "artifacts": ["42"]}]


def test_same_capability_twice_keeps_every_artifact() -> None:
    grants, errors = normalize_grants(
        [
            {"capability": "identifiers_leaked", "artifacts": ["a", "b"]},
            {"capability": "identifiers_leaked", "artifacts": ["b", "c"], "note": "later"},
        ]
    )
    assert errors == []
    assert grants == [
        {"capability": "identifiers_leaked", "artifacts": ["a", "b", "c"], "note": "later"}
    ]
    merged = merge_grants(
        [{"capability": "identifiers_leaked", "artifacts": [str(i) for i in range(8)]}],
        [{"capability": "identifiers_leaked", "artifacts": ["x", "y", "z"]}],
    )
    assert len(merged[0]["artifacts"]) == MAX_ARTIFACTS


def test_merge_skips_corrupt_data_and_caps() -> None:
    corrupt: Any = [{"note": "x"}, "credential", {"capability": "root"}, None]
    assert merge_grants(corrupt, [_ADMIN]) == [_ADMIN]
    assert merge_grants(None, "garbage") == []

    many = [
        {"capability": "session_of_role", "role": f"r{i}", "request_id": str(i)} for i in range(8)
    ]
    capped = merge_grants(many[:4], many[4:])
    assert len(capped) == MAX_GRANTS
    assert capped[-1]["role"] == "r7"


# --- reporting --------------------------------------------------------------


async def test_create_stores_grants(report_state: ReportState) -> None:
    result = await _file(grants=[_ADMIN, {"capability": "credential"}])
    assert result["success"] is True, result
    assert report_state.vulnerability_reports[0]["grants"] == [_ADMIN, {"capability": "credential"}]


async def test_create_without_grants_stores_no_field(report_state: ReportState) -> None:
    assert (await _file())["success"] is True
    assert "grants" not in report_state.vulnerability_reports[0]


async def test_grant_request_id_must_be_part_of_the_evidence(report_state: ReportState) -> None:
    result = await _file(grants=[_ADMIN], http_exchange_ids=["1042"])
    assert result["success"] is False
    assert any("not in http_exchange_ids: 1088" in e for e in result["errors"])
    assert report_state.vulnerability_reports == []


async def test_invalid_grants_block_create(report_state: ReportState) -> None:
    result = await _file(grants=[{"capability": "root_shell"}])
    assert result["success"] is False
    assert report_state.vulnerability_reports == []


async def test_update_replaces_and_clears_grants(report_state: ReportState) -> None:
    await _file()
    report_id = report_state.vulnerability_reports[0]["id"]

    result = _do_update(
        report_id=report_id, update_reason="takeover proven", fields={"grants": [_ADMIN]}
    )
    assert result["success"] is True, result
    assert report_state.vulnerability_reports[0]["grants"] == [_ADMIN]

    result = _do_update(report_id=report_id, update_reason="session expired", fields={"grants": []})
    assert result["success"] is True, result
    assert report_state.vulnerability_reports[0]["grants"] == []


async def test_update_keeps_grants_pointing_at_evidence(report_state: ReportState) -> None:
    await _file(grants=[_ADMIN])
    report_id = report_state.vulnerability_reports[0]["id"]

    dropped = _do_update(
        report_id=report_id,
        update_reason="trim evidence",
        fields={"http_exchange_ids": ["1042"]},
    )
    assert dropped["success"] is False
    assert any("1088" in e for e in dropped["errors"])

    foreign = _do_update(
        report_id=report_id,
        update_reason="other session",
        fields={"grants": [{**_ADMIN, "request_id": "9999"}]},
    )
    assert foreign["success"] is False
    assert report_state.vulnerability_reports[0]["http_exchange_ids"] == ["1042", "1088"]
    assert report_state.vulnerability_reports[0]["grants"] == [_ADMIN]


async def test_dependency_findings_take_no_grants(report_state: ReportState) -> None:
    report_state.vulnerability_reports.append(
        {
            "id": "vuln-0001",
            "title": "CVE-2024-0001 in sample 1.0.0",
            "severity": "low",
            "finding_class": "dependency_cve",
        }
    )
    result = _do_update(
        report_id="vuln-0001",
        update_reason="x",
        fields={"grants": [{"capability": "credential"}]},
    )
    assert result["success"] is False
    assert "grants" not in report_state.vulnerability_reports[0]


async def test_same_root_cause_merges_grants(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _file(grants=[{"capability": "credential", "note": "first"}])

    async def _same_root(_candidate: Any, existing: list[dict[str, Any]]) -> dict[str, Any]:
        return {"is_duplicate": False, "same_root_cause": True, "duplicate_id": existing[0]["id"]}

    monkeypatch.setattr("strix.report.dedupe.check_duplicate", _same_root)
    result = await _file(
        endpoint="/v2/reset",
        http_exchange_ids=["2001"],
        grants=[{**_ADMIN, "request_id": "2001"}],
    )
    assert result.get("merged_into") == "vuln-0001", result
    report = report_state.vulnerability_reports[0]
    assert {"capability": "credential", "note": "first"} in report["grants"]
    assert {**_ADMIN, "request_id": "2001"} in report["grants"]

    # A later revision still accepts the merged grant: its request is the location's evidence.
    result = _do_update(
        report_id="vuln-0001", update_reason="note", fields={"title": "Reset token leak"}
    )
    assert result["success"] is True, result
    result = _do_update(
        report_id="vuln-0001",
        update_reason="keep merged grants",
        fields={"grants": [{**_ADMIN, "request_id": "2001"}]},
    )
    assert result["success"] is True, result


@pytest.mark.usefixtures("report_state")
async def test_list_reports_shows_grants() -> None:
    await _file(grants=[_ADMIN])
    listing = _do_list_reports(
        severity=None, finding_class=None, target=None, search=None, include_details=False
    )
    assert listing["reports"][0]["grants"] == [_ADMIN]


# --- rendering --------------------------------------------------------------


def test_markdown_names_the_gain_without_request_ids() -> None:
    report = {"id": "vuln-0001", "title": "t", "severity": "high", "grants": [_ADMIN]}
    md = render_vulnerability_md(report)
    assert "**Attacker Gains:** session_of_role (admin)" in md
    assert "1088" not in md
    assert "Attacker Gains" not in render_vulnerability_md({**report, "grants": []})


def test_attack_chain_collects_member_grants() -> None:
    reports = [
        {
            "id": "vuln-0001",
            "title": "Leak",
            "severity": "medium",
            "grants": [{"capability": "identifiers_leaked"}],
        },
        {"id": "vuln-0002", "title": "Reset", "severity": "high", "grants": [_ADMIN]},
        {"id": "vuln-0003", "title": "Plain", "severity": "low"},
    ]
    chain = {
        "id": "chain-1",
        "title": "Takeover",
        "severity": "critical",
        "report_ids": ["vuln-0001", "vuln-0002", "vuln-0003", "vuln-0404"],
        "steps": ["leak", "reset"],
        "impact": "admin",
    }
    document = build_attack_chain_document([chain], reports)
    built = document["chains"][0]
    assert built["grants"] == [{"capability": "identifiers_leaked"}, _ADMIN]
    md = render_attack_chains_markdown(document)
    assert "**Attacker gains along the way:** identifiers_leaked, session_of_role (admin)" in md
    assert "1088" not in md

    corrupt = [{**r, "grants": [{"note": "x"}, "y"]} for r in reports]
    assert "grants" not in build_attack_chain_document([chain], corrupt)["chains"][0]

    bare = build_attack_chain_document([{**chain, "report_ids": ["vuln-0003"]}], reports)
    assert "grants" not in bare["chains"][0]
    assert "Attacker gains" not in render_attack_chains_markdown(bare)
