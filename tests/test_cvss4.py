"""CVSS 4.0 by default, 3.1 on request: scored from the vector, every metric reasoned."""

from __future__ import annotations

import importlib
import json
import sys
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from strix.agents.prompt import render_scope_prompt
from strix.core.inputs import build_scope_context
from strix.report.cvss4 import format_cvss4, score_cvss4
from strix.report.cvss_rating import (
    CVSS_VERSION_ENV,
    cvss_ratings,
    get_cvss_version,
    normalize_cvss_version,
    rationale_markdown,
    set_cvss_version,
    validate_rationale,
)
from strix.report.docx_report import _finding_context
from strix.report.sarif import build_sarif_report
from strix.report.state import ReportState, set_global_report_state
from strix.report.writer import render_vulnerability_md
from strix.tools.reporting.tool import _do_create, _do_update


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

cli_main: Any = importlib.import_module("strix.interface.main")


_V4_CRITICAL = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
_V4_LOW = "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
_CVSS31 = {
    "attack_vector": "N",
    "attack_complexity": "L",
    "privileges_required": "N",
    "user_interaction": "N",
    "scope": "U",
    "confidentiality": "H",
    "integrity": "H",
    "availability": "N",
}
_WHY_40 = {
    "AV": "exploited over the internet",
    "AC": "one request",
    "AT": "no precondition",
    "PR": "no account",
    "UI": "no victim",
    "VC": "dumped the users table",
    "VI": "rewrote an order",
    "VA": "no outage seen",
    "SC": "no other system",
    "SI": "no other system",
    "SA": "no other system",
}
_WHY_31 = {
    "AV": "exploited over the internet",
    "AC": "one request",
    "PR": "no account",
    "UI": "no victim",
    "S": "same authority",
    "C": "dumped the users table",
    "I": "rewrote an order",
    "A": "no outage seen",
}


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="cvss-run")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


def _create_args(**overrides: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "title": "SQL injection in search",
        "description": "q is concatenated into SQL.",
        "impact": "Read the whole database.",
        "target": "https://app.example.test",
        "technical_analysis": "String concatenation in the search handler.",
        "poc_description": "1. send the payload",
        "poc_script_code": "GET /search?q=' OR 1=1--",
        "remediation_steps": "Use bound parameters.",
        "evidence": "All rows returned.",
        "assumptions": "None; unauthenticated.",
        "counterevidence": "No WAF or parameterization observed.",
        "confidence": "high",
        "severity_change_conditions": "Auth on the endpoint would lower it.",
        "fix_effort": "low",
        "cvss_breakdown": None,
        "cvss4_vector": _V4_CRITICAL,
        "cvss_rationale": _WHY_40,
        "endpoint": "/search",
        "method": "GET",
        "cve": None,
        "cwe": "CWE-89",
        "code_locations": None,
    }
    args.update(overrides)
    return args


# --- scoring and the version choice -----------------------------------------


def test_vectors_are_scored_and_bad_ones_explained() -> None:
    rating, error = score_cvss4(f"  {_V4_CRITICAL} ")
    assert error is None
    assert rating == {"vector": _V4_CRITICAL, "score": 9.3, "severity": "critical"}

    for bad, message in [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "starting with 'CVSS:4.0/'"),
        ("CVSS:4.0/AV:N", "Missing mandatory metrics"),
        ("CVSS:4.0/AV:Q/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", "Invalid"),
    ]:
        rating, error = score_cvss4(bad)
        assert rating is None
        assert error is not None
        assert message in error


def test_format_is_empty_without_a_rating() -> None:
    assert format_cvss4(None) == ""
    assert format_cvss4({"vector": 1}) == ""
    assert format_cvss4({"vector": _V4_CRITICAL, "score": 9.3, "severity": "critical"}) == (
        f"9.3 (Critical) {_V4_CRITICAL}"
    )


def test_version_defaults_to_40_and_follows_env_then_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert get_cvss_version() == "4.0"
    monkeypatch.setenv(CVSS_VERSION_ENV, "3.1")
    assert get_cvss_version() == "3.1"
    assert set_cvss_version("4") == "4.0"
    assert get_cvss_version() == "4.0"

    for raw, version in [("3", "3.1"), ("CVSS:3.1", "3.1"), ("v4.0", "4.0"), ("", None)]:
        assert normalize_cvss_version(raw) == version
    with pytest.raises(ValueError, match="not a CVSS version"):
        normalize_cvss_version("2.0")


def test_rationale_needs_every_metric_of_the_version_and_nothing_else() -> None:
    cleaned, errors = validate_rationale({k.lower(): f"  {v} " for k, v in _WHY_40.items()}, "4.0")
    assert errors == []
    assert cleaned["AV"] == "exploited over the internet"

    _, errors = validate_rationale(None, "4.0")
    assert "cvss_rationale is required" in errors[0]

    partial = {k: v for k, v in _WHY_40.items() if k not in {"AT", "SC"}}
    _, errors = validate_rationale({**partial, "S": "changed"}, "4.0")
    assert any("missing: AT, SC" in e for e in errors)
    assert any("not CVSS 4.0 base metrics: S" in e for e in errors)

    _, errors = validate_rationale({**_WHY_31, "PR": "   "}, "3.1")
    assert any("missing: PR" in e for e in errors)


# --- filing and revising ----------------------------------------------------


async def test_default_rates_with_the_40_vector_and_keeps_its_reasons(
    report_state: ReportState,
) -> None:
    result = await _do_create(**_create_args(cvss_breakdown={**_CVSS31, "attack_vector": "P"}))
    assert result["success"], result
    assert result["cvss_version"] == "4.0"
    assert result["cvss_vector"] == _V4_CRITICAL
    report = report_state.vulnerability_reports[0]
    assert report["severity"] == "critical"
    assert report["cvss"] == 9.3
    assert report["cvss_rationale"]["VC"] == "dumped the users table"

    ratings = dict(cvss_ratings(report))
    assert ratings["CVSS 4.0"] == f"9.3 (Critical) {_V4_CRITICAL}"
    assert ratings["CVSS 3.1"] == "6.1 (Medium) CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"

    markdown = render_vulnerability_md(report)
    assert f"**CVSS 4.0:** 9.3 (Critical) {_V4_CRITICAL}" in markdown
    assert "## CVSS 4.0 Rationale" in markdown
    assert "- **VC:H** dumped the users table" in markdown

    sarif = build_sarif_report(report_state.vulnerability_reports)
    result_entry = sarif["runs"][0]["results"][0]
    assert result_entry["properties"]["security-severity"] == "9.3"

    context = _finding_context(1, report)
    assert context["cvss_version"] == "4.0"
    assert context["cvss_vector"] == _V4_CRITICAL
    assert context["cvss31_vector"].startswith("CVSS:3.1/AV:P/")
    assert context["cvss_rationale"][0] == {
        "metric": "AV",
        "value": "N",
        "reason": "exploited over the internet",
    }


async def test_default_refuses_a_report_without_the_40_vector_or_its_reasons(
    report_state: ReportState,
) -> None:
    result = await _do_create(**_create_args(cvss4_vector=None, cvss_breakdown=_CVSS31))
    assert not result["success"]
    assert any("cvss4_vector is required" in e for e in result["errors"])

    result = await _do_create(**_create_args(cvss_rationale=_WHY_31))
    assert not result["success"]
    assert any("missing: AT" in e for e in result["errors"])
    assert report_state.vulnerability_reports == []


async def test_31_scan_rates_with_the_breakdown_and_shows_40_beside_it(
    report_state: ReportState,
) -> None:
    set_cvss_version("3.1")
    result = await _do_create(
        **_create_args(cvss_breakdown=_CVSS31, cvss4_vector=_V4_LOW, cvss_rationale=_WHY_31)
    )
    assert result["success"], result
    report = report_state.vulnerability_reports[0]
    assert report["severity"] == "critical"  # from the 3.1 breakdown, not the low 4.0 vector
    assert report["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    assert dict(cvss_ratings(report))["CVSS 4.0"] == format_cvss4(report["cvss4"])

    missing = await _do_create(**_create_args(title="Other", cvss_rationale=_WHY_31))
    assert not missing["success"]
    assert any("cvss_breakdown" in e for e in missing["errors"])


async def test_revised_40_vector_needs_reasons_and_re_rates(report_state: ReportState) -> None:
    await _do_create(**_create_args(cvss_breakdown=_CVSS31))
    report = report_state.vulnerability_reports[0]
    report_id = report["id"]

    bare = _do_update(
        report_id=report_id, update_reason="local only", fields={"cvss4_vector": _V4_LOW}
    )
    assert not bare["success"]
    assert "cvss_rationale is required" in bare["errors"][0]
    assert report["severity"] == "critical"

    why_low = {**_WHY_40, "AV": "needs a shell on the host", "VC": "reads one config value"}
    result = _do_update(
        report_id=report_id,
        update_reason="Only reachable from the host.",
        fields={"cvss4_vector": _V4_LOW, "cvss_rationale": why_low},
    )
    assert result["success"], result
    assert result["severity"] == "low"
    assert report["cvss_vector"] == _V4_LOW
    assert report["cvss_rationale"]["AV"] == "needs a shell on the host"
    assert "cvss_breakdown" not in report  # the old 3.1 vector no longer matches

    reasons_only = _do_update(
        report_id=report_id,
        update_reason="Clearer reason.",
        fields={"cvss_rationale": {**why_low, "AT": "needs the debug flag set"}},
    )
    assert reasons_only["success"], reasons_only
    assert report["cvss_rationale"]["AT"] == "needs the debug flag set"
    assert report["cvss_vector"] == _V4_LOW


def test_old_reports_without_a_version_still_render() -> None:
    legacy = {"cvss": 7.5, "cvss4": {"vector": _V4_CRITICAL, "score": 9.3, "severity": "critical"}}
    assert cvss_ratings(legacy) == [
        ("CVSS", "7.5"),
        ("CVSS 4.0", f"9.3 (Critical) {_V4_CRITICAL}"),
    ]
    assert rationale_markdown(legacy) == ""


# --- prompt, CLI and resume -------------------------------------------------


def test_prompt_names_the_scan_version() -> None:
    config: dict[str, Any] = {"targets": []}
    assert "Rate every finding with CVSS 4.0" in render_scope_prompt(build_scope_context(config))
    config["cvss_version"] = "3.1"
    prompt = render_scope_prompt(build_scope_context(config))
    assert "Rate every finding with CVSS 3.1" in prompt
    assert "(AV, AC, PR, UI, S, C, I, A)" in prompt


def _argv(monkeypatch: pytest.MonkeyPatch, *extra: str) -> None:
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "-t", "https://a.example.test", *extra])


def test_flag_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    _argv(monkeypatch)
    assert cli_main.parse_arguments().cvss_version is None  # the default applies at scan start
    _argv(monkeypatch, "--cvss-version", "3.1")
    assert cli_main.parse_arguments().cvss_version == "3.1"
    monkeypatch.setenv(CVSS_VERSION_ENV, "3.1")
    _argv(monkeypatch)
    assert cli_main.parse_arguments().cvss_version == "3.1"
    monkeypatch.setenv(CVSS_VERSION_ENV, "2")
    with pytest.raises(SystemExit):
        cli_main.parse_arguments()


def _resumable_run(tmp_path: Path, record_extra: dict[str, Any]) -> None:
    run_dir = tmp_path / "amberowl_runs" / "pentest_abcd"
    (run_dir / ".state").mkdir(parents=True)
    (run_dir / ".state" / "agents.json").write_text("{}", encoding="utf-8")
    record = {
        "run_name": "pentest_abcd",
        "targets_info": [{"type": "web_application", "details": {"original": "https://t.com/"}}],
        "local_sources": [],
        "instruction": "",
        "scan_mode": "deep",
        **record_extra,
    }
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")


@pytest.mark.parametrize(
    ("record_extra", "expected"),
    [({"cvss_version": "4.0"}, "4.0"), ({"cvss_version": "3.1"}, "3.1"), ({}, "3.1")],
)
def test_resume_keeps_the_runs_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    record_extra: dict[str, Any],
    expected: str,
) -> None:
    monkeypatch.setattr(
        cli_main,
        "load_settings",
        lambda: SimpleNamespace(runtime=SimpleNamespace(max_local_copy_mb=1024)),
    )
    monkeypatch.chdir(tmp_path)
    _resumable_run(tmp_path, record_extra)
    monkeypatch.setattr(sys, "argv", ["strix", "--resume", "pentest_abcd"])
    assert cli_main.parse_arguments().cvss_version == expected


async def test_reasons_alone_follow_the_reports_own_version(report_state: ReportState) -> None:
    set_cvss_version("3.1")
    await _do_create(
        **_create_args(cvss_breakdown=_CVSS31, cvss4_vector=None, cvss_rationale=_WHY_31)
    )
    report = report_state.vulnerability_reports[0]
    set_cvss_version("4.0")  # resumed with --cvss-version 4.0

    result = _do_update(
        report_id=report["id"],
        update_reason="Clearer reason.",
        fields={"cvss_rationale": {**_WHY_31, "S": "one security authority"}},
    )
    assert result["success"], result
    assert report["cvss_rationale"]["S"] == "one security authority"

    report.pop("cvss_vector")  # a report from before the version choice
    orphan = _do_update(
        report_id=report["id"], update_reason="why", fields={"cvss_rationale": _WHY_40}
    )
    assert not orphan["success"]
    assert "no vector to explain" in orphan["errors"][0]


async def test_new_vector_with_the_same_score_drops_the_stale_other_vector(
    report_state: ReportState,
) -> None:
    await _do_create(**_create_args(cvss_breakdown=_CVSS31))
    report = report_state.vulnerability_reports[0]
    same_score = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:H/SC:N/SI:N/SA:N"
    result = _do_update(
        report_id=report["id"],
        update_reason="It was availability, not integrity.",
        fields={"cvss4_vector": same_score, "cvss_rationale": _WHY_40},
    )
    assert result["success"], result
    assert report["cvss_vector"] == same_score
    assert "cvss_breakdown" not in report


def test_env_var_does_not_switch_a_resumed_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        cli_main,
        "load_settings",
        lambda: SimpleNamespace(runtime=SimpleNamespace(max_local_copy_mb=1024)),
    )
    monkeypatch.chdir(tmp_path)
    _resumable_run(tmp_path, {"cvss_version": "4.0"})
    monkeypatch.setenv(CVSS_VERSION_ENV, "3.1")
    monkeypatch.setattr(sys, "argv", ["strix", "--resume", "pentest_abcd"])
    assert cli_main.parse_arguments().cvss_version == "4.0"
    monkeypatch.setattr(sys, "argv", ["strix", "--resume", "pentest_abcd", "--cvss-version", "3.1"])
    assert cli_main.parse_arguments().cvss_version == "3.1"
