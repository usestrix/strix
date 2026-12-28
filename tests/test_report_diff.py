"""Unit tests for run-to-run finding matching (strix.report.diff)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.diff_cli import _new_findings_fail, run_diff
from strix.report.coverage import build_coverage_document, write_coverage
from strix.report.diff import (
    DiffError,
    _redact_target,
    compare_runs,
    dumps_diff,
    load_run,
    match_findings,
    resolve_run_spec,
)
from strix.report.sarif import fingerprints_for_finding, write_sarif
from strix.report.state import ReportState
from strix.report.writer import read_run_record, write_run_record, write_vulnerabilities


if TYPE_CHECKING:
    from pathlib import Path

    from strix.report.diff import MatchMode


def sample_finding(
    vuln_id: str,
    title: str,
    *,
    severity: str = "high",
    file: str = "app.py",
    line: int = 4,
    cwe: str | None = "CWE-89",
    timestamp: str = "2026-11-01T10:00:00+00:00",
    snippet: str | None = None,
) -> dict[str, Any]:
    finding: dict[str, Any] = {
        "id": vuln_id,
        "title": title,
        "severity": severity,
        "timestamp": timestamp,
        "code_locations": [{"file": file, "start_line": line}],
    }
    if cwe is not None:
        finding["cwe"] = cwe
    if snippet is not None:
        finding["code_locations"][0]["snippet"] = snippet
    return finding


def write_fixture_run(
    parent: Path,
    name: str,
    reports: list[dict[str, Any]],
    *,
    under_strix_runs: bool = True,
    targets: list[str] | None = None,
    targets_info: list[dict[str, Any]] | None = None,
    omit_targets_info: bool = False,
    diff_scope: dict[str, Any] | None = None,
    scan_mode: str | None = "quick",
    omit_scan_mode: bool = False,
    start_time: str = "2026-11-01T10:00:00+00:00",
    status: str = "completed",
) -> Path:
    """Write a run directory with the real artifact writers."""
    run_dir = parent / "strix_runs" / name if under_strix_runs else parent / name
    run_dir.mkdir(parents=True, exist_ok=True)
    record: dict[str, Any] = {
        "run_id": name,
        "run_name": name,
        "start_time": start_time,
        "end_time": start_time if status == "completed" else None,
        "status": status,
        **({} if omit_scan_mode else {"scan_mode": scan_mode}),
    }
    if not omit_targets_info:
        if targets_info is not None:
            record["targets_info"] = targets_info
        else:
            resolved_targets = ["https://app.example.com"] if targets is None else targets
            record["targets_info"] = [{"original": target} for target in resolved_targets]
    if diff_scope is not None:
        record["diff_scope"] = diff_scope
    write_run_record(run_dir, record)
    # A real clean completed run does not write vulnerabilities.json.
    if reports:
        write_vulnerabilities(run_dir, reports, set())
    write_sarif(run_dir, reports)
    return run_dir


def _retest_reports() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    baseline = [
        sample_finding(
            "vuln-0001", "SQL Injection in get_user", file="app.py", line=4, cwe="CWE-89"
        ),
        sample_finding(
            "vuln-0002",
            "Cross-site scripting in search",
            file="search.py",
            line=18,
            cwe="CWE-79",
        ),
        sample_finding(
            "vuln-0003",
            "CSRF on settings form",
            severity="high",
            file="settings.py",
            line=22,
            cwe="CWE-352",
        ),
        sample_finding(
            "vuln-0004",
            "IDOR in user profile",
            severity="medium",
            file="users.py",
            line=9,
            cwe="CWE-639",
        ),
    ]
    current = [
        sample_finding(
            "vuln-0001",
            "SQL Injection in get_user",
            file="db/query.py",
            line=12,
            cwe="CWE-89",
        ),
        sample_finding(
            "vuln-0002",
            "CSRF on settings form",
            severity="medium",
            file="settings.py",
            line=22,
            cwe="CWE-352",
        ),
        sample_finding(
            "vuln-0003",
            "Command injection in upload handler",
            severity="high",
            file="upload.py",
            line=40,
            cwe="CWE-77",
        ),
    ]
    return baseline, current


def test_fingerprints_for_finding_match_sarif_emission(tmp_path: Path) -> None:
    report = sample_finding("vuln-0001", "SQL Injection in get_user")
    write_sarif(tmp_path, [report])
    doc = json.loads((tmp_path / "findings.sarif").read_text(encoding="utf-8"))
    result = doc["runs"][0]["results"][0]
    fingerprints = fingerprints_for_finding(report)

    assert fingerprints.primary == result["partialFingerprints"]["primaryLocationLineHash"]
    assert fingerprints.vuln_class == result["properties"]["strix_vuln_class_hash"]


def test_moved_file_changes_primary_but_not_class_fingerprint() -> None:
    original = sample_finding("vuln-0001", "SQL Injection in get_user", file="app.py", line=4)
    moved = sample_finding("vuln-0001", "SQL Injection in get_user", file="db/query.py", line=12)
    left = fingerprints_for_finding(original)
    right = fingerprints_for_finding(moved)

    assert left.primary != right.primary
    assert left.vuln_class == right.vuln_class
    assert left.vuln_class is not None


def test_match_findings_new_fixed_and_still_present(tmp_path: Path) -> None:
    baseline = [
        sample_finding("vuln-0001", "SQL Injection in get_user"),
        sample_finding("vuln-0002", "CSRF on settings form", cwe="CWE-352", file="form.py"),
    ]
    current = [
        sample_finding("vuln-0001", "SQL Injection in get_user"),
        sample_finding(
            "vuln-0009",
            "Command injection in upload handler",
            file="upload.py",
            cwe="CWE-77",
        ),
    ]
    _, snapshots_a = load_run(write_fixture_run(tmp_path, "a", baseline))
    _, snapshots_b = load_run(write_fixture_run(tmp_path, "b", current))
    new, fixed, still = match_findings(snapshots_a, snapshots_b, match="strict")

    assert [item.title for item in new] == ["Command injection in upload handler"]
    assert [item.title for item in fixed] == ["CSRF on settings form"]
    assert [item.title for item in still] == ["SQL Injection in get_user"]
    assert still[0].id_baseline == "vuln-0001"
    assert still[0].id_current == "vuln-0001"


def test_match_findings_marks_severity_change(tmp_path: Path) -> None:
    baseline = [
        sample_finding("vuln-0003", "CSRF on settings form", severity="high", cwe="CWE-352")
    ]
    current = [
        sample_finding("vuln-0001", "CSRF on settings form", severity="medium", cwe="CWE-352")
    ]
    _, snapshots_a = load_run(write_fixture_run(tmp_path, "a", baseline))
    _, snapshots_b = load_run(write_fixture_run(tmp_path, "b", current))
    new, fixed, still = match_findings(snapshots_a, snapshots_b, match="strict")

    assert new == []
    assert fixed == []
    assert still[0].severity_baseline == "high"
    assert still[0].severity_current == "medium"


def test_strict_match_pairs_renumbered_locationless_findings_by_title(tmp_path: Path) -> None:
    first = {
        **sample_finding("vuln-0001", "SQL injection in search"),
        "code_locations": [],
    }
    second = {
        **sample_finding("vuln-0002", "SQL injection in lookup", severity="low"),
        "code_locations": [],
    }
    baseline = write_fixture_run(tmp_path, "a", [first, second])
    current = write_fixture_run(
        tmp_path,
        "b",
        [{**second, "id": "vuln-0001"}, {**first, "id": "vuln-0002"}],
    )
    primary = fingerprints_for_finding(first).primary
    assert primary is not None
    assert primary == fingerprints_for_finding(second).primary

    diff = compare_runs(baseline, current)

    assert diff.new == diff.fixed == []
    assert diff.severity_changed == 0
    assert [(item.id_baseline, item.id_current) for item in diff.still_present] == [
        ("vuln-0001", "vuln-0002"),
        ("vuln-0002", "vuln-0001"),
    ]


@pytest.mark.parametrize("keep_sibling", [False, True])
def test_strict_match_leaves_unrelated_locationless_findings_unpaired(
    tmp_path: Path, keep_sibling: bool
) -> None:
    before = {**sample_finding("vuln-0001", "SQL injection in search"), "code_locations": []}
    after = {**before, "title": "SQL injection in billing"}
    sibling = (
        [{**before, "id": "vuln-0002", "title": "SQL injection in lookup"}] if keep_sibling else []
    )
    primary = fingerprints_for_finding(before).primary
    assert primary is not None
    assert primary == fingerprints_for_finding(after).primary

    baseline = write_fixture_run(tmp_path, "a", [before, *sibling])
    current = write_fixture_run(tmp_path, "b", [after, *sibling])
    diff = compare_runs(baseline, current)

    assert [(item.title, item.severity) for item in diff.new] == [(after["title"], "high")]
    assert [item.title for item in diff.fixed] == [before["title"]]
    assert [item.title for item in diff.still_present] == [item["title"] for item in sibling]


def test_strict_match_pairs_line_move_without_weakness_by_normalized_title(tmp_path: Path) -> None:
    baseline = write_fixture_run(
        tmp_path,
        "a",
        [sample_finding("vuln-0001", "Open redirect in login", cwe=None, snippet="sink(value)")],
    )
    current = write_fixture_run(
        tmp_path,
        "b",
        [
            sample_finding(
                "vuln-0002", "OPEN  REDIRECT in login", line=8, cwe=None, snippet="sink(value)"
            )
        ],
    )

    diff = compare_runs(baseline, current)

    assert diff.new == diff.fixed == []
    assert [(item.id_baseline, item.id_current) for item in diff.still_present] == [
        ("vuln-0001", "vuln-0002")
    ]


@pytest.mark.parametrize(("baseline_cwe", "current_cwe"), [("CWE-89", None), (None, "CWE-89")])
def test_strict_match_pairs_line_move_with_weakness_on_one_side(
    tmp_path: Path, baseline_cwe: str | None, current_cwe: str | None
) -> None:
    before = sample_finding(
        "vuln-0001", "SQL Injection in search", line=40, cwe=baseline_cwe, snippet="sink(value)"
    )
    after = sample_finding(
        "vuln-0002", "SQL INJECTION  in search", line=52, cwe=current_cwe, snippet="sink(value)"
    )
    baseline = write_fixture_run(tmp_path, "a", [before])
    current = write_fixture_run(tmp_path, "b", [after])

    diff = compare_runs(baseline, current)

    assert diff.new == diff.fixed == []
    assert [(item.id_baseline, item.id_current) for item in diff.still_present] == [
        ("vuln-0001", "vuln-0002")
    ]
    assert not _new_findings_fail(diff, "high")


@pytest.mark.parametrize("current_cwes", [("CWE-79",), (None, "CWE-79")])
def test_strict_match_requires_unique_compatible_line_move(
    tmp_path: Path, current_cwes: tuple[str | None, ...]
) -> None:
    title = "Injection in search"
    baseline = write_fixture_run(
        tmp_path, "a", [sample_finding("vuln-0001", title, line=40, snippet="sink(value)")]
    )
    candidates = [
        sample_finding(f"vuln-{index:04d}", title, line=50 + index, cwe=cwe, snippet="sink(value)")
        for index, cwe in enumerate(current_cwes, start=2)
    ]
    current = write_fixture_run(tmp_path, "b", candidates)

    diff = compare_runs(baseline, current)

    assert diff.still_present == []
    assert [item.id_baseline for item in diff.fixed] == ["vuln-0001"]
    assert {item.id_current for item in diff.new} == {item["id"] for item in candidates}


@pytest.mark.parametrize(
    ("match", "current_severity"),
    [("strict", "high"), ("strict", "low"), ("class", "high")],
)
def test_match_findings_pairs_line_move(
    tmp_path: Path, match: MatchMode, current_severity: str
) -> None:
    baseline_finding = sample_finding(
        "vuln-0001", "SQL Injection in search", line=40, snippet="sink(query, value)"
    )
    baseline_finding.update(method=" get ", endpoint=" /search ")
    current_finding = sample_finding(
        "vuln-0002",
        "SQL Injection in search",
        line=52,
        severity=current_severity,
        snippet="sink(query,\n    value)",
    )
    current_finding.update(method="GET", endpoint="/search")
    baseline = write_fixture_run(tmp_path, "a", [baseline_finding])
    current = write_fixture_run(tmp_path, "b", [current_finding])

    diff = compare_runs(baseline, current, match=match)

    assert diff.new == []
    assert diff.fixed == []
    assert len(diff.still_present) == 1
    finding = diff.still_present[0]
    assert finding.location_baseline == "app.py:40"
    assert finding.location_current == "app.py:52"
    assert finding.severity_baseline == "high"
    assert finding.severity_current == current_severity


@pytest.mark.parametrize(
    ("baseline_snippet", "current_snippet"),
    [("sink(search)", "sink(billing)"), (None, None)],
    ids=["different-sinks", "missing-snippets"],
)
def test_strict_match_leaves_line_moves_without_matching_snippets_unpaired(
    tmp_path: Path, baseline_snippet: str | None, current_snippet: str | None
) -> None:
    before = sample_finding("vuln-0001", "Finding", line=40, snippet=baseline_snippet)
    after = sample_finding("vuln-0002", "Finding", line=52, snippet=current_snippet)
    before.update(method="GET", endpoint="/search")
    after.update(method="GET", endpoint="/search")
    baseline = write_fixture_run(tmp_path, "a", [before])
    current = write_fixture_run(tmp_path, "b", [after])

    diff = compare_runs(baseline, current)

    assert [item.id_current for item in diff.new] == ["vuln-0002"]
    assert [item.id_baseline for item in diff.fixed] == ["vuln-0001"]
    assert diff.still_present == []


def test_strict_match_leaves_line_moves_on_different_routes_unpaired(tmp_path: Path) -> None:
    baseline_finding = sample_finding("vuln-0001", "SQL Injection", line=40, snippet="sink(value)")
    baseline_finding.update(method="GET", endpoint="/search")
    current_finding = sample_finding("vuln-0002", "SQL Injection", line=52, snippet="sink(value)")
    current_finding.update(method="POST", endpoint="/billing")
    baseline = write_fixture_run(tmp_path, "a", [baseline_finding])
    current = write_fixture_run(tmp_path, "b", [current_finding])

    diff = compare_runs(baseline, current, match="strict")

    assert [item.id_current for item in diff.new] == ["vuln-0002"]
    assert [item.id_baseline for item in diff.fixed] == ["vuln-0001"]
    assert diff.still_present == []


def test_strict_match_keeps_new_finding_at_shared_line_new(tmp_path: Path) -> None:
    # One primary group: same weakness, file and line; only the title names the route.
    def finding(vuln_id: str, title: str) -> dict[str, Any]:
        return sample_finding(vuln_id, title, line=40)

    baseline = write_fixture_run(
        tmp_path,
        "a",
        [
            finding("vuln-0001", "SQL Injection in /admin"),
            finding("vuln-0002", "SQL Injection in /billing"),
        ],
    )
    current = write_fixture_run(
        tmp_path,
        "b",
        [
            finding("vuln-0003", "SQL Injection in /admin"),
            finding("vuln-0004", "SQL Injection in /exports"),
        ],
    )

    diff = compare_runs(baseline, current, match="strict")

    assert [(item.id_baseline, item.id_current) for item in diff.still_present] == [
        ("vuln-0001", "vuln-0003")
    ]
    assert [item.id_current for item in diff.new] == ["vuln-0004"]
    assert [item.id_baseline for item in diff.fixed] == ["vuln-0002"]


def test_strict_match_leaves_ambiguous_line_moves_unpaired(tmp_path: Path) -> None:
    baseline = write_fixture_run(
        tmp_path,
        "a",
        [
            sample_finding("vuln-0001", "SQL Injection in search", line=40, snippet="sink(value)"),
            sample_finding("vuln-0002", "SQL Injection in search", line=60, snippet="sink(value)"),
        ],
    )
    current = write_fixture_run(
        tmp_path,
        "b",
        [
            sample_finding("vuln-0001", "SQL Injection in search", line=52, snippet="sink(value)"),
            sample_finding("vuln-0002", "SQL Injection in search", line=72, snippet="sink(value)"),
        ],
    )

    diff = compare_runs(baseline, current)

    assert diff.still_present == []
    assert {finding.location for finding in diff.new} == {"app.py:52", "app.py:72"}
    assert {finding.location for finding in diff.fixed} == {"app.py:40", "app.py:60"}


def test_strict_match_pairs_line_moves_of_same_weakness_by_title(tmp_path: Path) -> None:
    baseline = write_fixture_run(
        tmp_path,
        "a",
        [
            sample_finding("vuln-0001", "SQL Injection in search", line=40, snippet="sink(value)"),
            sample_finding("vuln-0002", "SQL Injection in lookup", line=60, snippet="sink(value)"),
        ],
    )
    current = write_fixture_run(
        tmp_path,
        "b",
        [
            sample_finding("vuln-0001", "SQL Injection in search", line=52, snippet="sink(value)"),
            sample_finding("vuln-0002", "SQL Injection in lookup", line=72, snippet="sink(value)"),
        ],
    )

    diff = compare_runs(baseline, current)

    assert diff.new == diff.fixed == []
    assert {(item.location_baseline, item.location_current) for item in diff.still_present} == {
        ("app.py:40", "app.py:52"),
        ("app.py:60", "app.py:72"),
    }


def test_strict_match_keeps_new_same_weakness_finding_in_same_file_new(tmp_path: Path) -> None:
    baseline = write_fixture_run(
        tmp_path, "a", [sample_finding("vuln-0001", "SQL Injection in search", line=40)]
    )
    current = write_fixture_run(
        tmp_path, "b", [sample_finding("vuln-0001", "SQL Injection in billing", line=52)]
    )

    diff = compare_runs(baseline, current)

    assert diff.still_present == []
    assert [item.location for item in diff.new] == ["app.py:52"]
    assert [item.location for item in diff.fixed] == ["app.py:40"]
    assert _new_findings_fail(diff, "high")


def test_strict_match_without_weakness_ignores_reordered_finding_ids(tmp_path: Path) -> None:
    first = sample_finding("vuln-0001", "Open redirect in login", line=4, cwe=None)
    second = sample_finding("vuln-0002", "Open redirect in login", line=30, cwe=None)
    baseline = write_fixture_run(tmp_path, "a", [first, second])
    current = write_fixture_run(
        tmp_path, "b", [{**second, "id": "vuln-0001"}, {**first, "id": "vuln-0002"}]
    )

    diff = compare_runs(baseline, current)

    assert diff.new == diff.fixed == []
    assert sorted((item.id_baseline, item.id_current) for item in diff.still_present) == [
        ("vuln-0001", "vuln-0002"),
        ("vuln-0002", "vuln-0001"),
    ]


def test_strict_match_without_weakness_keeps_different_titles_sharing_id_apart(
    tmp_path: Path,
) -> None:
    before = sample_finding("vuln-0001", "Open redirect in login", cwe=None)
    after = sample_finding("vuln-0001", "Hardcoded secret in config", cwe=None)
    assert fingerprints_for_finding(before).primary != fingerprints_for_finding(after).primary

    diff = compare_runs(
        write_fixture_run(tmp_path, "a", [before]),
        write_fixture_run(tmp_path, "b", [after]),
    )

    assert diff.still_present == []
    assert [item.title for item in diff.new] == ["Hardcoded secret in config"]
    assert [item.title for item in diff.fixed] == ["Open redirect in login"]
    assert _new_findings_fail(diff, "high")


def test_class_match_pairs_a_finding_whose_path_moved(tmp_path: Path) -> None:
    baseline, current = _retest_reports()
    _, snapshots_a = load_run(write_fixture_run(tmp_path, "a", baseline))
    _, snapshots_b = load_run(write_fixture_run(tmp_path, "b", current))

    new_strict, fixed_strict, still_strict = match_findings(
        snapshots_a, snapshots_b, match="strict"
    )
    assert any(item.title.startswith("SQL Injection") for item in new_strict)
    assert any(item.title.startswith("SQL Injection") for item in fixed_strict)
    assert not any(item.title.startswith("SQL Injection") for item in still_strict)

    new_class, fixed_class, still_class = match_findings(snapshots_a, snapshots_b, match="class")
    assert [item.title for item in new_class] == ["Command injection in upload handler"]
    assert {item.title for item in fixed_class} == {
        "Cross-site scripting in search",
        "IDOR in user profile",
    }
    still_titles = {item.title for item in still_class}
    assert still_titles == {"SQL Injection in get_user", "CSRF on settings form"}
    moved = next(item for item in still_class if item.title.startswith("SQL Injection"))
    assert moved.location_baseline == "app.py:4"
    assert moved.location_current == "db/query.py:12"


def test_class_match_leaves_unrelated_findings_unpaired(tmp_path: Path) -> None:
    baseline = [
        sample_finding("vuln-0001", "SQL Injection in search", file="search.py"),
        sample_finding("vuln-0002", "SQL Injection in billing", file="billing.py"),
        sample_finding("vuln-0003", "SQL Injection in exports", file="exports.py"),
    ]
    current = [
        sample_finding("vuln-0004", "SQL Injection in imports", file="imports.py"),
        sample_finding("vuln-0005", "SQL injection in  SEARCH", file="db/search.py"),
    ]
    assert len({fingerprints_for_finding(item).vuln_class for item in baseline + current}) == 1
    baseline_dir = write_fixture_run(tmp_path, "baseline", baseline)
    current_dir = write_fixture_run(tmp_path, "current", current)
    diff = compare_runs(baseline_dir, current_dir, match="class")

    assert [(item.id_baseline, item.id_current) for item in diff.still_present] == [
        ("vuln-0001", "vuln-0005")
    ]
    assert {item.id_baseline for item in diff.fixed} == {"vuln-0002", "vuln-0003"}
    assert [item.id_current for item in diff.new] == ["vuln-0004"]
    assert _new_findings_fail(diff, "high")


@pytest.mark.parametrize("match", ["strict", "class"])
def test_match_findings_is_order_independent_with_duplicates(
    tmp_path: Path, match: MatchMode
) -> None:
    duplicate = sample_finding("vuln-0001", "SQL Injection in search", file="search.py")
    other = sample_finding("vuln-0002", "SQL Injection in billing", file="billing.py")
    baseline_dir = write_fixture_run(tmp_path, "baseline", [duplicate, other])
    current_dir = write_fixture_run(
        tmp_path, "current", [duplicate, duplicate, other, {**duplicate, "severity": "medium"}]
    )
    _, baseline = load_run(baseline_dir)
    _, current = load_run(current_dir)

    result = match_findings(baseline, current, match=match)
    new, fixed, still = result
    assert [item.severity_current for item in new] == ["high", "medium"]
    assert fixed == []
    assert {item.id_current: item.severity_current for item in still} == {
        "vuln-0001": "high",
        "vuln-0002": "high",
    }
    assert match_findings(baseline, current[::-1], match=match) == result


def test_class_match_pairs_finding_without_cwe_or_cve_across_id_and_path_changes(
    tmp_path: Path,
) -> None:
    baseline_finding = sample_finding(
        "vuln-0001",
        "Open redirect in login callback",
        file="auth/views.py",
        line=14,
        cwe=None,
    )
    current_finding = sample_finding(
        "vuln-0005",
        "Open redirect in login callback",
        file="web/auth/login.py",
        line=42,
        cwe=None,
    )
    baseline_dir = write_fixture_run(tmp_path, "before-fix", [baseline_finding])
    current_dir = write_fixture_run(
        tmp_path,
        "after-fix",
        [current_finding],
        start_time="2026-11-02T10:00:00+00:00",
    )

    diff = compare_runs(baseline_dir, current_dir, match="class")

    assert diff.new == []
    assert diff.fixed == []
    assert len(diff.still_present) == 1
    still = diff.still_present[0]
    assert still.title == "Open redirect in login callback"
    assert still.id_baseline == "vuln-0001"
    assert still.id_current == "vuln-0005"
    assert still.location_baseline == "auth/views.py:14"
    assert still.location_current == "web/auth/login.py:42"

    # SARIF ruleId still uses the finding id while strix_vuln_class_hash stays stable.
    baseline_sarif = json.loads((baseline_dir / "findings.sarif").read_text(encoding="utf-8"))
    current_sarif = json.loads((current_dir / "findings.sarif").read_text(encoding="utf-8"))
    baseline_result = baseline_sarif["runs"][0]["results"][0]
    current_result = current_sarif["runs"][0]["results"][0]
    assert baseline_result["ruleId"] == "vuln-0001"
    assert current_result["ruleId"] == "vuln-0005"
    assert (
        baseline_result["properties"]["strix_vuln_class_hash"]
        == current_result["properties"]["strix_vuln_class_hash"]
    )
    assert (
        fingerprints_for_finding(baseline_finding).vuln_class
        == baseline_result["properties"]["strix_vuln_class_hash"]
    )


def test_class_match_pairs_reworded_title_without_cwe_or_cve(tmp_path: Path) -> None:
    baseline_finding = sample_finding(
        "vuln-0001",
        "Open redirect in login callback",
        file="auth/views.py",
        line=14,
        cwe=None,
    )
    current_finding = sample_finding(
        "vuln-0003",
        "Open redirect in authentication callback",
        file="web/auth/login.py",
        line=42,
        cwe=None,
    )
    assert (
        fingerprints_for_finding(baseline_finding).vuln_class
        == fingerprints_for_finding(current_finding).vuln_class
    )

    baseline_dir = write_fixture_run(tmp_path, "before", [baseline_finding])
    current_dir = write_fixture_run(
        tmp_path,
        "after",
        [current_finding],
        start_time="2026-11-02T10:00:00+00:00",
    )
    diff = compare_runs(baseline_dir, current_dir, match="class")

    assert diff.new == []
    assert diff.fixed == []
    assert len(diff.still_present) == 1


def test_class_fingerprint_without_cwe_or_cve_keeps_classes_apart() -> None:
    redirect = sample_finding("vuln-0001", "Open redirect in login callback", cwe=None)
    ssrf = sample_finding("vuln-0002", "SSRF in webhook fetcher", cwe=None)
    assert fingerprints_for_finding(redirect).vuln_class != (
        fingerprints_for_finding(ssrf).vuln_class
    )


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("https://admin:s3cret@example.com/app", "https://admin:***@example.com/app"),
        ("https://user:pass@[::1]:8443/app?x=1#top", "https://user:***@[::1]:8443/app?x=1#top"),
        ("https://user@example.com/app", "https://user@example.com/app"),
        ("ssh://git@github.com/org/repo.git", "ssh://git@github.com/org/repo.git"),
        ("https://alice@example.com/app", "https://alice@example.com/app"),
        ("https://ghp_example@github.com/org/repo.git", "https://***@github.com/org/repo.git"),
        (
            "https://ghp_example:x-oauth-basic@github.com/org/repo.git",
            "https://***:***@github.com/org/repo.git",
        ),
        (
            "https://glpat-secret:@gitlab.com/org/repo.git",
            "https://***:***@gitlab.com/org/repo.git",
        ),
        (
            "https://x-access-token:ghs_secret@github.com/org/repo.git",
            "https://***:***@github.com/org/repo.git",
        ),
        ("https://aZ0bY1cX2dW3eV4fU5gT@[::1]:8443/app", "https://***@[::1]:8443/app"),
        (
            "https://aZ0bY1cX2dW3eV4fU5gT:p4ss@[::1]:8443/app",
            "https://***:***@[::1]:8443/app",
        ),
        (
            "https://example.com/app?token=one&access_token=two&API_KEY=three&view=full#top",
            "https://example.com/app?token=***&access_token=***&API_KEY=***&view=full#top",
        ),
        (
            "HTTPS://example.com/app?view=a%20b&empty#top",
            "HTTPS://example.com/app?view=a%20b&empty#top",
        ),
        (
            "HTTPS://example.com/?next=https%3a%2f%2fb.example%2f#view=a%20b",
            "HTTPS://example.com/?next=https%3a%2f%2fb.example%2f#view=a%20b",
        ),
        (
            "https://example.com/#next=https%3A%2F%2Fb.example%2F%23TOKEN%3Dfragment-secret",
            "https://example.com/#next=https%3A%2F%2Fb.example%2F%23TOKEN%3D***",
        ),
        ("https://example.com/app", "https://example.com/app"),
        ("/work/repo", "/work/repo"),
        ("owner/repo", "owner/repo"),
        ("https://user:pass@[::1", "https://user:pass@[::1"),
    ],
)
def test_redact_target(target: str, expected: str) -> None:
    assert _redact_target(target) == expected


@pytest.mark.parametrize(
    ("target", "secret", "redacted"),
    [
        ("https://admin:{}@example.com/app", "s3cret", "https://admin:***@example.com/app"),
        (
            "https://{}:x-oauth-basic@example.com/app",
            "ghp_example",
            "https://***:***@example.com/app",
        ),
        ("https://{}@example.com/app", "ghp_example", "https://***@example.com/app"),
        ("https://example.com/app?token={}", "query-secret", "https://example.com/app?token=***"),
        (
            "https://app.example/#access_token={}",
            "fragment-secret",
            "https://app.example/#access_token=***",
        ),
        (
            "https://a.example/login?next=https%3A%2F%2Fuser%3A{}%40b.example%2F%3Ftoken%3Dxyz",
            "nested-password",
            "https://a.example/login?next=https%3A%2F%2Fuser%3A***%40b.example%2F%3Ftoken%3D***",
        ),
    ],
)
def test_compare_runs_redacts_target_credentials(
    tmp_path: Path, target: str, secret: str, redacted: str
) -> None:
    baseline_target = target.format(secret)
    finding = {
        **sample_finding("vuln-0001", "SQL Injection in search"),
        "code_locations": [],
        "target": baseline_target,
    }
    baseline = write_fixture_run(tmp_path, "baseline", [finding], targets=[baseline_target])
    current = write_fixture_run(
        tmp_path, "current", [], targets=[target.format(f"{secret}-changed")]
    )

    diff = compare_runs(baseline, current)

    metadata = diff.baseline.to_json()
    assert metadata["targets"] == [redacted]
    assert diff.current.to_json()["targets"] == [redacted]
    assert diff.fixed == []
    assert diff.not_rechecked[0].location == redacted
    assert diff.scope_narrowed
    serialized = dumps_diff(diff)
    assert secret not in serialized
    assert f"{secret}-changed" not in serialized
    assert diff.warnings == [f"targets differ ({redacted} vs {redacted})"]


@pytest.mark.parametrize(
    ("extra", "secret", "expected_location"),
    [
        (
            {"method": "GET", "endpoint": "https://u:p4ss@example.com/api/items"},
            "p4ss",
            "GET https://u:***@example.com/api/items",
        ),
        (
            {"method": "POST", "endpoint": "https://ghp_secret@example.com/hook?token=qsecret"},
            "ghp_secret",
            "POST https://***@example.com/hook?token=***",
        ),
        (
            {"endpoint": "https://user:s3cret@example.com/plain"},
            "s3cret",
            "https://user:***@example.com/plain",
        ),
        (
            {"target": "https://admin:t4rget@example.com/app"},
            "t4rget",
            "https://admin:***@example.com/app",
        ),
        (
            {"target": "https://example.com/app?api_key=k3y"},
            "k3y",
            "https://example.com/app?api_key=***",
        ),
    ],
)
def test_compare_runs_redacts_finding_endpoint_and_target_locations(
    tmp_path: Path, extra: dict[str, str], secret: str, expected_location: str
) -> None:
    finding = {
        **sample_finding("vuln-0001", "SQL Injection in search"),
        "code_locations": [],
        **extra,
    }
    baseline = write_fixture_run(tmp_path, "baseline", [])
    current = write_fixture_run(tmp_path, "current", [finding])

    diff = compare_runs(baseline, current)

    assert len(diff.new) == 1
    item = diff.new[0]
    assert item.location == expected_location
    assert item.location_current == expected_location
    assert item.location_baseline is None

    serialized = dumps_diff(diff)
    assert secret not in serialized
    assert "qsecret" not in serialized
    payload = json.loads(serialized)
    assert payload["new"][0]["location"] == expected_location
    assert payload["new"][0]["location_current"] == expected_location
    assert payload["new"][0]["location_baseline"] is None


def test_compare_runs_redacts_still_present_baseline_and_current_locations(
    tmp_path: Path,
) -> None:
    baseline_endpoint_finding = {
        **sample_finding("vuln-0001", "SQL Injection in search", cwe="CWE-89"),
        "code_locations": [],
        "method": "GET",
        "endpoint": "https://user:base-pass@example.com/v1/search?token=base-tok",
    }
    current_endpoint_finding = {
        **sample_finding("vuln-0002", "SQL Injection in search", cwe="CWE-89"),
        "code_locations": [],
        "method": "GET",
        "endpoint": "https://user:curr-pass@example.com/v2/search?token=curr-tok",
    }
    baseline_target_finding = {
        **sample_finding("vuln-0003", "Cross-site scripting in portal", cwe="CWE-79"),
        "code_locations": [],
        "target": "https://admin:target-pass@Example.COM/portal/",
    }
    current_target_finding = {
        **sample_finding("vuln-0004", "Cross-site scripting in portal", cwe="CWE-79"),
        "code_locations": [],
        "target": "https://admin:target-pass@example.com/portal",
    }

    baseline = write_fixture_run(
        tmp_path,
        "baseline",
        [baseline_endpoint_finding, baseline_target_finding],
    )
    current = write_fixture_run(
        tmp_path,
        "current",
        [current_endpoint_finding, current_target_finding],
    )

    diff = compare_runs(baseline, current, match="class")

    assert diff.new == []
    assert diff.fixed == []
    by_title = {item.title: item for item in diff.still_present}

    endpoint_item = by_title["SQL Injection in search"]
    assert endpoint_item.location_baseline == "GET https://user:***@example.com/v1/search?token=***"
    assert endpoint_item.location_current == "GET https://user:***@example.com/v2/search?token=***"
    assert endpoint_item.location == "GET https://user:***@example.com/v2/search?token=***"

    target_item = by_title["Cross-site scripting in portal"]
    assert target_item.location_baseline == "https://admin:***@Example.COM/portal/"
    assert target_item.location_current == "https://admin:***@example.com/portal"
    assert target_item.location == "https://admin:***@example.com/portal"

    serialized = dumps_diff(diff)
    for leaked in (
        "base-pass",
        "base-tok",
        "curr-pass",
        "curr-tok",
        "target-pass",
    ):
        assert leaked not in serialized
    payload = json.loads(serialized)
    still_by_title = {item["title"]: item for item in payload["still_present"]}
    assert (
        still_by_title["SQL Injection in search"]["location_baseline"]
        == "GET https://user:***@example.com/v1/search?token=***"
    )
    assert (
        still_by_title["SQL Injection in search"]["location_current"]
        == "GET https://user:***@example.com/v2/search?token=***"
    )
    assert (
        still_by_title["Cross-site scripting in portal"]["location_baseline"]
        == "https://admin:***@Example.COM/portal/"
    )
    assert (
        still_by_title["Cross-site scripting in portal"]["location_current"]
        == "https://admin:***@example.com/portal"
    )


def test_compare_runs_warns_on_different_targets_and_scan_modes(tmp_path: Path) -> None:
    report = [sample_finding("vuln-0001", "SQL Injection in get_user")]
    write_fixture_run(
        tmp_path,
        "run-a",
        report,
        targets=["https://app.example.com"],
        scan_mode="quick",
    )
    write_fixture_run(
        tmp_path,
        "run-b",
        report,
        targets=["https://staging.example.com"],
        scan_mode="deep",
        start_time="2026-11-02T10:00:00+00:00",
    )

    diff = compare_runs(tmp_path / "strix_runs" / "run-a", tmp_path / "strix_runs" / "run-b")

    assert any(warning.startswith("targets differ") for warning in diff.warnings)
    assert any(warning.startswith("scan modes differ") for warning in diff.warnings)
    assert len(diff.still_present) == 1
    assert diff.new == []
    assert diff.fixed == []


def test_resolve_run_spec_accepts_name_or_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = write_fixture_run(tmp_path, "named-run", [])
    copied = write_fixture_run(
        tmp_path / "elsewhere",
        "copied-run",
        [],
        under_strix_runs=False,
    )
    monkeypatch.chdir(tmp_path)

    assert resolve_run_spec("named-run") == run_dir
    assert resolve_run_spec(str(copied)) == copied
    assert resolve_run_spec("./strix_runs/named-run") == run_dir


def test_resolve_run_spec_missing_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(DiffError, match="No run named 'ghost'"):
        resolve_run_spec("ghost")


def test_load_run_missing_findings_file_on_completed_run_is_empty(tmp_path: Path) -> None:
    run_dir = tmp_path / "bare"
    run_dir.mkdir()
    write_run_record(run_dir, {"run_name": "bare", "status": "completed"})
    meta, findings = load_run(run_dir)
    assert findings == []
    assert meta.completed


def test_load_run_clean_completed_run_via_report_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="clean-retest")
    state.run_record["scan_mode"] = "quick"
    state.run_record["targets_info"] = [{"original": "https://app.example.com"}]
    state.save_run_data(mark_complete=True)
    run_dir = state.get_run_dir()

    assert not (run_dir / "vulnerabilities.json").is_file()
    meta, findings = load_run(run_dir)
    assert findings == []
    assert meta.completed
    assert meta.name == "clean-retest"


def test_compare_runs_clean_retest_marks_baseline_findings_fixed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    baseline = write_fixture_run(
        tmp_path, "before-fix", [sample_finding("vuln-0001", "SQL Injection in get_user")]
    )
    state = ReportState(run_name="after-fix")
    state.run_record["scan_mode"] = "quick"
    state.run_record["targets_info"] = [{"original": "https://app.example.com"}]
    state.save_run_data(mark_complete=True)

    diff = compare_runs(baseline, state.get_run_dir())

    assert [item.title for item in diff.fixed] == ["SQL Injection in get_user"]
    assert diff.new == []
    assert diff.still_present == []
    assert diff.not_rechecked == []
    assert diff.current.completed


@pytest.mark.parametrize(("candidate_count", "withdrawal_count"), [(1, 1), (2, 1), (2, 2)])
def test_compare_runs_matches_withdrawals_one_to_one(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    candidate_count: int,
    withdrawal_count: int,
) -> None:
    monkeypatch.chdir(tmp_path)
    candidates = [
        sample_finding(f"vuln-{index:04d}", "SQL Injection in get_user", file=f"app{index}.py")
        for index in range(candidate_count)
    ]
    baseline = write_fixture_run(
        tmp_path,
        "before-fix",
        [
            *candidates,
            sample_finding("vuln-0003", "CSRF on settings form", cwe="CWE-352", file="form.py"),
        ],
    )
    state = ReportState(run_name="after-fix")
    state.run_record["scan_mode"] = "quick"
    state.run_record["targets_info"] = [{"original": "https://app.example.com"}]
    for _ in range(withdrawal_count):
        report_id = state.add_vulnerability_report(
            title="SQL injection in  get_user", severity="high"
        )
        assert report_id
        assert state.delete_vulnerability_report(report_id, delete_reason="Not exploitable.")
    state.save_run_data(mark_complete=True)

    diff = compare_runs(baseline, state.get_run_dir())

    candidate_ids = [item["id"] for item in candidates]
    ambiguous = candidate_count > withdrawal_count
    assert [item.id_baseline for item in diff.withdrawn] == ([] if ambiguous else candidate_ids)
    assert [item.id_baseline for item in diff.not_rechecked] == (candidate_ids if ambiguous else [])
    assert [item.title for item in diff.fixed] == ["CSRF on settings form"]
    assert diff.to_json()["summary"]["withdrawn"] == (0 if ambiguous else candidate_count)


@pytest.mark.parametrize(
    ("baseline_mode", "current_mode", "narrowed", "omit_scan_mode"),
    [
        ("deep", "quick", True, False),
        ("standard", "quick", True, False),
        ("quick", "deep", False, False),
        ("quick", "quick", False, False),
        ("deep", "deep", False, False),
        pytest.param(None, None, True, True, id="absent"),
        pytest.param(None, None, True, False, id="null"),
        pytest.param("", "", True, False, id="blank"),
        pytest.param("custom", "custom", True, False, id="unknown"),
    ],
)
def test_compare_runs_scan_mode_coverage(
    tmp_path: Path,
    baseline_mode: str | None,
    current_mode: str | None,
    narrowed: bool,
    omit_scan_mode: bool,
) -> None:
    baseline = write_fixture_run(
        tmp_path,
        "a",
        [sample_finding("vuln-0001", "SQL Injection in get_user")],
        scan_mode=baseline_mode,
        omit_scan_mode=omit_scan_mode,
    )
    current = write_fixture_run(
        tmp_path, "b", [], scan_mode=current_mode, omit_scan_mode=omit_scan_mode
    )

    diff = compare_runs(baseline, current)

    assert diff.scope_narrowed is narrowed
    assert [item.id_baseline for item in diff.not_rechecked] == (["vuln-0001"] if narrowed else [])
    assert len(diff.fixed) == (0 if narrowed else 1)


@pytest.mark.parametrize("status", ["running", "interrupted", "failed", "stopped"])
def test_incomplete_current_run_reports_missing_findings_as_not_rechecked(
    tmp_path: Path, status: str
) -> None:
    baseline = write_fixture_run(
        tmp_path,
        "before-fix",
        [
            sample_finding("vuln-0001", "SQL Injection in get_user"),
            sample_finding(
                "vuln-0002",
                "Cross-site scripting in search",
                file="search.py",
                line=18,
                cwe="CWE-79",
            ),
        ],
    )
    current = write_fixture_run(
        tmp_path,
        "after-partial",
        [sample_finding("vuln-0001", "SQL Injection in get_user")],
        status=status,
        start_time="2026-11-02T10:00:00+00:00",
    )

    diff = compare_runs(baseline, current)

    assert [item.title for item in diff.still_present] == ["SQL Injection in get_user"]
    assert diff.fixed == []
    assert [item.title for item in diff.not_rechecked] == ["Cross-site scripting in search"]
    assert not diff.current.completed
    assert any("not re-checked, not fixed" in warning for warning in diff.warnings)
    assert any(f"status: {status}" in warning for warning in diff.warnings)


def test_completed_current_run_still_reports_missing_findings_as_fixed(tmp_path: Path) -> None:
    baseline = write_fixture_run(
        tmp_path,
        "before-fix",
        [
            sample_finding("vuln-0001", "SQL Injection in get_user"),
            sample_finding(
                "vuln-0002",
                "Cross-site scripting in search",
                file="search.py",
                line=18,
                cwe="CWE-79",
            ),
        ],
    )
    current = write_fixture_run(
        tmp_path,
        "after-fix",
        [sample_finding("vuln-0001", "SQL Injection in get_user")],
        start_time="2026-11-02T10:00:00+00:00",
    )

    diff = compare_runs(baseline, current)

    assert [item.title for item in diff.fixed] == ["Cross-site scripting in search"]
    assert diff.not_rechecked == []
    assert diff.current.completed


def _coverage_entry(**overrides: Any) -> dict[str, Any]:
    """One closed ledger row recorded by the child agent, for a gap-free record."""
    entry: dict[str, Any] = {
        "surface": "GET /health",
        "risk_area": "information disclosure",
        "outcome": "no_issue_found",
        "evidence": "returns no sensitive data",
        "agent_id": "child",
        "agent_name": "sqli-agent",
        "created_at": "2026-11-02 10:00:00 UTC",
    }
    entry.update(overrides)
    return entry


def _write_coverage(
    run_dir: Path,
    *,
    agent_status: str,
    exit_reason: str,
    entries: list[dict[str, Any]] | None = None,
    agent_graph: dict[str, Any] | None = None,
) -> None:
    """Write ``coverage.json`` with the real builder for a completed run.

    The child agent records one closed surface by default, so the document
    carries no gaps of its own and completeness depends only on the agent
    status and exit reason.
    """
    write_coverage(
        run_dir,
        build_coverage_document(
            run_record=read_run_record(run_dir),
            entries=[_coverage_entry()] if entries is None else entries,
            agent_graph=agent_graph
            if agent_graph is not None
            else {
                "statuses": {"root": "completed", "child": agent_status},
                "names": {"root": "root", "child": "sqli-agent"},
                "parent_of": {"child": "root"},
            },
            vulnerability_reports=[],
            exit_reason=exit_reason,
        ),
    )


def _write_gapped_coverage(run_dir: Path, gap_kind: str) -> None:
    """Write ``coverage.json`` via the real builder recording one *gap_kind*.

    The producer's completeness flag reacts to how a run ended, not to the
    work its own ``gaps`` list says was never examined, so every document
    built here says ``complete: true`` while naming unexamined work.
    """
    agent_graph: dict[str, Any] = {
        "statuses": {"root": "completed", "child": "completed"},
        "names": {"root": "root", "child": "sqli-agent"},
        "parent_of": {"child": "root"},
    }
    entries: list[dict[str, Any]] = [_coverage_entry()]
    if gap_kind == "needs_follow_up":
        entries.append(
            _coverage_entry(
                surface="POST /api/orders/{id}",
                risk_area="IDOR / object-level authorization",
                outcome="needs_follow_up",
                evidence="no credentials for a second account",
            )
        )
    elif gap_kind == "unrecorded_risk_class":
        # The child carried a risk-class skill but recorded only an
        # unrelated surface, so the class is unaccounted for.
        agent_graph["metadata"] = {
            "child": {"skills": ["vulnerabilities/sql_injection"], "task": "hunt for sqli"}
        }
    elif gap_kind == "agent_recorded_no_coverage":
        entries = []
    else:
        raise AssertionError(f"unknown gap kind: {gap_kind}")
    _write_coverage(
        run_dir,
        agent_status="completed",
        exit_reason="finished_by_tool",
        entries=entries,
        agent_graph=agent_graph,
    )


@pytest.mark.parametrize(
    ("agent_status", "exit_reason", "partial"),
    [
        pytest.param("completed", "finished_by_tool", False, id="complete"),
        pytest.param("crashed", "finished_by_tool", True, id="agent-crashed"),
        pytest.param("completed", "budget_exceeded", True, id="budget-stop"),
    ],
)
def test_completed_run_with_incomplete_coverage_reports_missing_findings_as_not_rechecked(
    tmp_path: Path, agent_status: str, exit_reason: str, partial: bool
) -> None:
    baseline = write_fixture_run(
        tmp_path,
        "before-fix",
        [
            sample_finding("vuln-0001", "SQL Injection in get_user"),
            sample_finding(
                "vuln-0002",
                "Cross-site scripting in search",
                file="search.py",
                line=18,
                cwe="CWE-79",
            ),
        ],
    )
    current = write_fixture_run(
        tmp_path,
        "after-partial",
        [sample_finding("vuln-0001", "SQL Injection in get_user")],
        start_time="2026-11-02T10:00:00+00:00",
    )
    _write_coverage(current, agent_status=agent_status, exit_reason=exit_reason)

    diff = compare_runs(baseline, current)

    assert diff.current.completed
    assert not diff.scope_narrowed
    assert [item.title for item in diff.still_present] == ["SQL Injection in get_user"]
    missing = ["Cross-site scripting in search"]
    assert [item.title for item in diff.not_rechecked] == (missing if partial else [])
    assert [item.title for item in diff.fixed] == ([] if partial else missing)
    assert any("coverage record marks it incomplete" in w for w in diff.warnings) is partial


@pytest.mark.parametrize(
    ("agent_status", "exit_reason"),
    [
        pytest.param("crashed", "finished_by_tool", id="agent-crashed"),
        pytest.param("completed", "budget_exceeded", id="budget-stop"),
    ],
)
def test_partial_coverage_baseline_clean_retest_is_not_confirmed_fixed(
    tmp_path: Path, agent_status: str, exit_reason: str
) -> None:
    """A coverage-partial baseline is treated like an unfinished one.

    The completed current run did re-check the baseline's finding, so the
    classification stays ``fixed`` exactly as with an unfinished baseline,
    but the warning marks the comparison incomplete and the exit code in
    ``run_diff`` keeps the fix from being confirmed by a passing gate.
    """
    baseline = write_fixture_run(
        tmp_path, "before-partial", [sample_finding("vuln-0001", "SQL Injection in get_user")]
    )
    _write_coverage(baseline, agent_status=agent_status, exit_reason=exit_reason)
    current = write_fixture_run(tmp_path, "after-fix", [], start_time="2026-11-02T10:00:00+00:00")

    diff = compare_runs(baseline, current)

    assert diff.baseline.completed
    assert diff.baseline.coverage_partial
    assert diff.current.completed
    assert [item.title for item in diff.fixed] == ["SQL Injection in get_user"]
    assert diff.new == []
    assert diff.not_rechecked == []
    assert diff.warnings == [
        "run 'before-partial' completed but its coverage record marks it incomplete"
    ]


@pytest.mark.parametrize(
    ("agent_status", "exit_reason"),
    [
        pytest.param("crashed", "finished_by_tool", id="agent-crashed"),
        pytest.param("completed", "budget_exceeded", id="budget-stop"),
    ],
)
def test_partial_coverage_baseline_current_finding_is_not_confirmed_new(
    tmp_path: Path, agent_status: str, exit_reason: str
) -> None:
    """A finding on a surface the partial baseline never reached stays unconfirmed.

    Like an unfinished baseline, the comparison still classifies the
    current-only finding as ``new``; the warning and the ``run_diff`` exit
    code keep that result from confirming a regression or failing
    ``--fail-on-new`` as one.
    """
    baseline = write_fixture_run(tmp_path, "before-partial", [])
    _write_coverage(baseline, agent_status=agent_status, exit_reason=exit_reason)
    current = write_fixture_run(
        tmp_path,
        "after-fix",
        [
            sample_finding(
                "vuln-0001",
                "Command injection in upload handler",
                file="upload.py",
                line=40,
                cwe="CWE-77",
            )
        ],
        start_time="2026-11-02T10:00:00+00:00",
    )

    diff = compare_runs(baseline, current)

    assert diff.baseline.completed
    assert diff.baseline.coverage_partial
    assert [item.title for item in diff.new] == ["Command injection in upload handler"]
    assert diff.fixed == []
    assert diff.warnings == [
        "run 'before-partial' completed but its coverage record marks it incomplete"
    ]


_GAP_KINDS = ("needs_follow_up", "unrecorded_risk_class", "agent_recorded_no_coverage")


@pytest.mark.parametrize("gap_kind", _GAP_KINDS)
def test_completed_run_with_coverage_gaps_reports_missing_findings_as_not_rechecked(
    tmp_path: Path, gap_kind: str
) -> None:
    """A completed run whose coverage names unexamined work is an incomplete re-test.

    ``completeness.complete`` stays true through every one of these gap
    kinds, so the completeness flag alone would call the run clean. The
    gaps say surfaces in scope were never examined, so a baseline finding
    the run did not report is not re-checked, not fixed.
    """
    baseline = write_fixture_run(
        tmp_path,
        "before-fix",
        [
            sample_finding("vuln-0001", "SQL Injection in get_user"),
            sample_finding(
                "vuln-0002",
                "Cross-site scripting in search",
                file="search.py",
                line=18,
                cwe="CWE-79",
            ),
        ],
    )
    current = write_fixture_run(
        tmp_path,
        "after-gaps",
        [sample_finding("vuln-0001", "SQL Injection in get_user")],
        start_time="2026-11-02T10:00:00+00:00",
    )
    _write_gapped_coverage(current, gap_kind)

    diff = compare_runs(baseline, current)

    assert diff.current.completed
    assert diff.current.coverage_complete is True
    assert diff.current.coverage_gap_kinds == (gap_kind,)
    assert diff.current.coverage_partial
    assert not diff.scope_narrowed
    assert [item.title for item in diff.still_present] == ["SQL Injection in get_user"]
    assert [item.title for item in diff.not_rechecked] == ["Cross-site scripting in search"]
    assert diff.fixed == []
    assert any(
        f"reports unexamined work ({gap_kind})" in warning
        and "not re-checked, not fixed" in warning
        for warning in diff.warnings
    )


@pytest.mark.parametrize("gap_kind", _GAP_KINDS)
def test_coverage_gap_baseline_clean_retest_is_not_confirmed_fixed(
    tmp_path: Path, gap_kind: str
) -> None:
    """A baseline whose coverage names unexamined work is treated like a partial one.

    The completed current run did re-check the baseline's finding, so the
    classification stays ``fixed`` exactly as with a coverage-partial
    baseline, but the warning names the gap kind and the exit code in
    ``run_diff`` keeps the fix from being confirmed by a passing gate.
    """
    baseline = write_fixture_run(
        tmp_path, "before-gaps", [sample_finding("vuln-0001", "SQL Injection in get_user")]
    )
    _write_gapped_coverage(baseline, gap_kind)
    current = write_fixture_run(tmp_path, "after-fix", [], start_time="2026-11-02T10:00:00+00:00")

    diff = compare_runs(baseline, current)

    assert diff.baseline.completed
    assert diff.baseline.coverage_complete is True
    assert diff.baseline.coverage_gap_kinds == (gap_kind,)
    assert diff.baseline.coverage_partial
    assert diff.current.completed
    assert [item.title for item in diff.fixed] == ["SQL Injection in get_user"]
    assert diff.new == []
    assert diff.not_rechecked == []
    assert diff.warnings == [
        f"run 'before-gaps' completed but its coverage record reports unexamined work ({gap_kind})"
    ]


@pytest.mark.parametrize("gap_kind", _GAP_KINDS)
def test_coverage_gap_baseline_current_finding_is_not_confirmed_new(
    tmp_path: Path, gap_kind: str
) -> None:
    """A finding on a surface the gapped baseline never reached stays unconfirmed.

    Like a coverage-partial baseline, the comparison still classifies the
    current-only finding as ``new``; the warning and the ``run_diff`` exit
    code keep that result from confirming a regression or failing
    ``--fail-on-new`` as one.
    """
    baseline = write_fixture_run(tmp_path, "before-gaps", [])
    _write_gapped_coverage(baseline, gap_kind)
    current = write_fixture_run(
        tmp_path,
        "after-fix",
        [
            sample_finding(
                "vuln-0001",
                "Command injection in upload handler",
                file="upload.py",
                line=40,
                cwe="CWE-77",
            )
        ],
        start_time="2026-11-02T10:00:00+00:00",
    )

    diff = compare_runs(baseline, current)

    assert diff.baseline.completed
    assert diff.baseline.coverage_partial
    assert [item.title for item in diff.new] == ["Command injection in upload handler"]
    assert diff.fixed == []
    assert diff.warnings == [
        f"run 'before-gaps' completed but its coverage record reports unexamined work ({gap_kind})"
    ]


def test_coverage_warning_names_incomplete_flag_and_gap_kinds_together(
    tmp_path: Path,
) -> None:
    """A record that both stopped short and named unexamined work says both."""
    baseline = write_fixture_run(
        tmp_path, "before-fix", [sample_finding("vuln-0001", "SQL Injection in get_user")]
    )
    current = write_fixture_run(
        tmp_path, "after-partial", [], start_time="2026-11-02T10:00:00+00:00"
    )
    _write_coverage(current, agent_status="running", exit_reason="budget_exceeded", entries=[])

    diff = compare_runs(baseline, current)

    assert diff.current.coverage_gap_kinds == ("agent_recorded_no_coverage",)
    assert [item.id_baseline for item in diff.not_rechecked] == ["vuln-0001"]
    assert diff.fixed == []
    assert diff.warnings == [
        "run 'after-partial' completed but its coverage record marks it incomplete "
        "and reports unexamined work (agent_recorded_no_coverage); "
        "findings missing from this run are not re-checked, not fixed"
    ]


def test_unreadable_coverage_record_does_not_change_classification(tmp_path: Path) -> None:
    baseline = write_fixture_run(
        tmp_path, "before-fix", [sample_finding("vuln-0001", "SQL Injection in get_user")]
    )
    current = write_fixture_run(tmp_path, "after-fix", [])
    (current / "coverage.json").write_text("{not json", encoding="utf-8")

    diff = compare_runs(baseline, current)

    assert [item.id_baseline for item in diff.fixed] == ["vuln-0001"]
    assert diff.not_rechecked == []


def test_load_run_rejects_non_object_findings_entries(tmp_path: Path) -> None:
    run_dir = write_fixture_run(tmp_path, "damaged", [])
    (run_dir / "vulnerabilities.json").write_text("[null]", encoding="utf-8")
    with pytest.raises(DiffError, match="non-object entry at index 0"):
        load_run(run_dir)


def test_load_run_rejects_mixed_non_object_findings_entries(tmp_path: Path) -> None:
    run_dir = write_fixture_run(
        tmp_path, "damaged-mixed", [sample_finding("vuln-0001", "SQL Injection in get_user")]
    )
    payload = [sample_finding("vuln-0001", "SQL Injection in get_user"), None]
    (run_dir / "vulnerabilities.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(DiffError, match="non-object entry at index 1"):
        load_run(run_dir)


def test_damaged_findings_list_does_not_compare_as_clean(tmp_path: Path) -> None:
    baseline = write_fixture_run(
        tmp_path, "before-fix", [sample_finding("vuln-0001", "SQL Injection in get_user")]
    )
    current = write_fixture_run(tmp_path, "after-fix", [])
    (current / "vulnerabilities.json").write_text("[null]", encoding="utf-8")
    with pytest.raises(DiffError, match="non-object"):
        compare_runs(baseline, current)


def test_load_run_corrupt_vulnerabilities_json(tmp_path: Path) -> None:
    run_dir = write_fixture_run(tmp_path, "bad-json", [])
    (run_dir / "vulnerabilities.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(DiffError, match="unreadable"):
        load_run(run_dir)


def test_load_run_invalid_utf8_vulnerabilities_json(tmp_path: Path) -> None:
    run_dir = write_fixture_run(tmp_path, "bad-encoding", [])
    (run_dir / "vulnerabilities.json").write_bytes(b"[\xff\xfe]")
    with pytest.raises(DiffError, match="unreadable"):
        load_run(run_dir)


def test_load_run_corrupt_run_json(tmp_path: Path) -> None:
    run_dir = write_fixture_run(tmp_path, "bad-record", [])
    (run_dir / "run.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(DiffError, match="unreadable"):
        load_run(run_dir)


def test_load_run_invalid_utf8_run_json(tmp_path: Path) -> None:
    run_dir = write_fixture_run(tmp_path, "bad-record-encoding", [])
    (run_dir / "run.json").write_bytes(b"\xff\xfe not utf-8")
    with pytest.raises(DiffError, match="unreadable"):
        load_run(run_dir)


def test_redact_target_masks_token_or_opaque_username_with_password() -> None:
    assert (
        _redact_target("https://ghp_secret123:x-oauth-basic@github.com/org/repo.git")
        == "https://***:***@github.com/org/repo.git"
    )
    assert (
        _redact_target("https://aZ0bY1cX2dW3eV4fU5gT:p4ss@example.com/app")
        == "https://***:***@example.com/app"
    )
    assert (
        _redact_target("https://alice:p4ss@example.com/app") == "https://alice:***@example.com/app"
    )


def test_compare_runs_dropped_target_marks_uncovered_findings_not_rechecked(
    tmp_path: Path,
) -> None:
    on_a = {
        **sample_finding("vuln-0001", "SQL Injection on host A", file="a.py"),
        "target": "https://A.Example.COM/",
    }
    on_b = {
        **sample_finding("vuln-0002", "XSS on host B", file="b.py", cwe="CWE-79"),
        "target": "https://b.example.com",
    }
    without_target = sample_finding(
        "vuln-0003", "CSRF without recorded target", file="c.py", cwe="CWE-352"
    )
    baseline = write_fixture_run(
        tmp_path,
        "before",
        [on_a, on_b, without_target],
        targets=["https://a.example.com", "https://b.example.com"],
    )
    current = write_fixture_run(tmp_path, "after", [], targets=["https://a.example.com"])

    diff = compare_runs(baseline, current)

    assert diff.scope_narrowed
    assert [item.id_baseline for item in diff.fixed] == ["vuln-0001"]
    assert {item.id_baseline for item in diff.not_rechecked} == {"vuln-0002", "vuln-0003"}
    assert any(warning.startswith("targets differ") for warning in diff.warnings)


def test_compare_runs_diff_scoped_retest_of_full_baseline_marks_not_rechecked(
    tmp_path: Path,
) -> None:
    finding = {
        **sample_finding("vuln-0001", "SQL Injection in get_user"),
        "target": "/work/repo",
    }
    baseline = write_fixture_run(
        tmp_path,
        "full-baseline",
        [finding],
        targets=["/work/repo"],
        diff_scope={"active": False, "mode": "full"},
    )
    current = write_fixture_run(
        tmp_path,
        "diff-retest",
        [],
        targets=["/work/repo"],
        diff_scope={
            "active": True,
            "mode": "diff",
            "repos": [{"source_path": "/work/repo", "analyzable_files": ["other.py"]}],
        },
    )

    diff = compare_runs(baseline, current)

    assert diff.scope_narrowed
    assert diff.fixed == []
    assert [item.id_baseline for item in diff.not_rechecked] == ["vuln-0001"]
    assert any("diff-scoped" in warning for warning in diff.warnings)


def test_compare_runs_full_or_matching_diff_scope_retest_still_gives_fixed(
    tmp_path: Path,
) -> None:
    finding = sample_finding("vuln-0001", "SQL Injection in get_user")
    baseline_diff = write_fixture_run(
        tmp_path,
        "diff-baseline",
        [finding],
        targets=["/work/repo"],
        diff_scope={"active": True, "mode": "diff"},
    )
    current_full = write_fixture_run(
        tmp_path,
        "full-retest",
        [],
        targets=["/work/repo"],
        diff_scope={"active": False, "mode": "full"},
    )
    current_diff = write_fixture_run(
        tmp_path,
        "diff-retest",
        [],
        targets=["/work/repo"],
        diff_scope={"active": True, "mode": "diff"},
    )

    for current in (current_full, current_diff):
        diff = compare_runs(baseline_diff, current)
        assert not diff.scope_narrowed
        assert [item.id_baseline for item in diff.fixed] == ["vuln-0001"]
        assert diff.not_rechecked == []


def test_compare_runs_same_targets_still_give_fixed(tmp_path: Path) -> None:
    finding = sample_finding("vuln-0001", "SQL Injection in get_user")
    baseline = write_fixture_run(
        tmp_path,
        "before",
        [finding],
        targets=["https://App.Example.COM/"],
    )
    current = write_fixture_run(
        tmp_path,
        "after",
        [],
        targets=["https://app.example.com"],
    )

    diff = compare_runs(baseline, current)

    assert not diff.scope_narrowed
    assert [item.id_baseline for item in diff.fixed] == ["vuln-0001"]
    assert diff.not_rechecked == []
    assert diff.warnings == []


@pytest.mark.parametrize(
    ("omit_baseline", "omit_current"),
    [(True, False), (False, True), (True, True)],
    ids=["missing-baseline", "missing-current", "missing-both"],
)
def test_compare_runs_missing_targets_info_is_conservative(
    tmp_path: Path, omit_baseline: bool, omit_current: bool
) -> None:
    finding = sample_finding("vuln-0001", "SQL Injection in get_user")
    baseline = write_fixture_run(
        tmp_path,
        "before",
        [finding],
        omit_targets_info=omit_baseline,
    )
    current = write_fixture_run(
        tmp_path,
        "after",
        [],
        omit_targets_info=omit_current,
    )

    diff = compare_runs(baseline, current)

    assert diff.scope_narrowed
    assert diff.fixed == []
    assert [item.id_baseline for item in diff.not_rechecked] == ["vuln-0001"]


def test_compare_runs_reads_real_targets_info_details_shape(tmp_path: Path) -> None:
    finding = {
        **sample_finding("vuln-0001", "SQL Injection in search"),
        "target": "https://example.com",
    }
    baseline = write_fixture_run(
        tmp_path,
        "before",
        [finding],
        targets_info=[
            {
                "type": "web_application",
                "original": "example.com",
                "details": {"target_url": "https://example.com"},
            }
        ],
    )
    current = write_fixture_run(
        tmp_path,
        "after",
        [],
        targets_info=[
            {
                "type": "web_application",
                "original": "https://example.com",
                "details": {"target_url": "https://example.com"},
            }
        ],
    )

    diff = compare_runs(baseline, current)

    assert not diff.scope_narrowed
    assert [item.id_baseline for item in diff.fixed] == ["vuln-0001"]
    assert diff.not_rechecked == []
    assert diff.warnings == []


@pytest.mark.parametrize("match", ["strict", "class"])
def test_pairing_same_title_method_and_endpoint_on_different_hosts_stays_new(
    tmp_path: Path, match: MatchMode
) -> None:
    host_a = {
        **sample_finding("vuln-0001", "IDOR in user profile", cwe="CWE-639"),
        "code_locations": [],
        "method": "GET",
        "endpoint": "/api/users/42",
        "target": "https://a.example.com",
    }
    host_b = {
        **sample_finding("vuln-0002", "IDOR in user profile", cwe="CWE-639"),
        "code_locations": [],
        "method": "GET",
        "endpoint": "/api/users/42",
        "target": "https://b.example.com",
    }
    assert fingerprints_for_finding(host_a).primary == fingerprints_for_finding(host_b).primary
    targets = ["https://a.example.com", "https://b.example.com"]
    baseline = write_fixture_run(tmp_path, "before", [host_a], targets=targets)
    current = write_fixture_run(tmp_path, "after", [host_b], targets=targets)

    diff = compare_runs(baseline, current, match=match)

    assert diff.still_present == []
    assert [item.id_current for item in diff.new] == ["vuln-0002"]
    assert [item.id_baseline for item in diff.fixed] == ["vuln-0001"]


@pytest.mark.parametrize("cwe", ["CWE-89", None])
def test_pairing_line_move_on_different_hosts_stays_new(tmp_path: Path, cwe: str | None) -> None:
    host_a = {
        **sample_finding(
            "vuln-0001", "SQL Injection in search", line=40, cwe=cwe, snippet="sink(value)"
        ),
        "method": "GET",
        "endpoint": "/search",
        "target": "https://a.example.com",
    }
    host_b = {
        **sample_finding(
            "vuln-0002", "SQL Injection in search", line=52, cwe=cwe, snippet="sink(value)"
        ),
        "method": "GET",
        "endpoint": "/search",
        "target": "https://b.example.com",
    }
    targets = ["https://a.example.com", "https://b.example.com"]
    baseline = write_fixture_run(tmp_path, "before", [host_a], targets=targets)
    current = write_fixture_run(tmp_path, "after", [host_b], targets=targets)

    diff = compare_runs(baseline, current, match="strict")

    assert diff.still_present == []
    assert [item.id_current for item in diff.new] == ["vuln-0002"]
    assert [item.id_baseline for item in diff.fixed] == ["vuln-0001"]


def test_pairing_class_mode_lone_leftover_on_different_hosts_stays_new(tmp_path: Path) -> None:
    host_a = {
        **sample_finding(
            "vuln-0001", "Open redirect in login callback", file="auth/a.py", line=10, cwe=None
        ),
        "target": "https://a.example.com",
    }
    host_b = {
        **sample_finding(
            "vuln-0002",
            "Open redirect in authentication callback",
            file="auth/b.py",
            line=30,
            cwe=None,
        ),
        "target": "https://b.example.com",
    }
    targets = ["https://a.example.com", "https://b.example.com"]
    baseline = write_fixture_run(tmp_path, "before", [host_a], targets=targets)
    current = write_fixture_run(tmp_path, "after", [host_b], targets=targets)

    diff = compare_runs(baseline, current, match="class")

    assert diff.still_present == []
    assert [item.id_current for item in diff.new] == ["vuln-0002"]
    assert [item.id_baseline for item in diff.fixed] == ["vuln-0001"]


@pytest.mark.parametrize("match", ["strict", "class"])
def test_pairing_cosmetic_target_differences_do_not_split_pair(
    tmp_path: Path, match: MatchMode
) -> None:
    before = {
        **sample_finding("vuln-0001", "SQL Injection in search", line=40, snippet="sink(value)"),
        "method": "GET",
        "endpoint": "/search",
        "target": "HTTPS://App.Example.COM:443/api/",
    }
    after = {
        **sample_finding(
            "vuln-0002",
            "SQL Injection in search",
            line=52 if match == "strict" else 40,
            snippet="sink(value)",
        ),
        "method": "GET",
        "endpoint": "/search",
        "target": "https://app.example.com/api",
    }
    baseline = write_fixture_run(tmp_path, "before", [before])
    current = write_fixture_run(tmp_path, "after", [after])

    diff = compare_runs(baseline, current, match=match)

    assert diff.new == []
    assert diff.fixed == []
    assert [(item.id_baseline, item.id_current) for item in diff.still_present] == [
        ("vuln-0001", "vuln-0002")
    ]


@pytest.mark.parametrize("match", ["strict", "class"])
@pytest.mark.parametrize(
    ("baseline_target", "current_target"),
    [
        ("https://a.example.com", None),
        (None, "https://a.example.com"),
        (None, None),
    ],
    ids=["missing-current", "missing-baseline", "missing-both"],
)
def test_pairing_missing_target_still_pairs(
    tmp_path: Path,
    match: MatchMode,
    baseline_target: str | None,
    current_target: str | None,
) -> None:
    before: dict[str, Any] = {
        **sample_finding("vuln-0001", "IDOR in user profile", cwe="CWE-639"),
        "code_locations": [],
        "method": "GET",
        "endpoint": "/api/users/42",
    }
    after: dict[str, Any] = {
        **sample_finding("vuln-0002", "IDOR in user profile", cwe="CWE-639"),
        "code_locations": [],
        "method": "GET",
        "endpoint": "/api/users/42",
    }
    if baseline_target is not None:
        before["target"] = baseline_target
    if current_target is not None:
        after["target"] = current_target
    baseline = write_fixture_run(tmp_path, "before", [before])
    current = write_fixture_run(tmp_path, "after", [after])

    diff = compare_runs(baseline, current, match=match)

    assert diff.new == []
    assert diff.fixed == []
    assert [(item.id_baseline, item.id_current) for item in diff.still_present] == [
        ("vuln-0001", "vuln-0002")
    ]


@pytest.mark.parametrize(
    ("baseline_target", "current_target"),
    [
        ("https://a.example.com", None),
        (None, "https://a.example.com"),
    ],
    ids=["missing-current", "missing-baseline"],
)
def test_pairing_line_move_missing_target_still_pairs(
    tmp_path: Path, baseline_target: str | None, current_target: str | None
) -> None:
    before: dict[str, Any] = {
        **sample_finding("vuln-0001", "SQL Injection in search", line=40, snippet="sink(value)"),
        "method": "GET",
        "endpoint": "/search",
    }
    after: dict[str, Any] = {
        **sample_finding("vuln-0002", "SQL Injection in search", line=52, snippet="sink(value)"),
        "method": "GET",
        "endpoint": "/search",
    }
    if baseline_target is not None:
        before["target"] = baseline_target
    if current_target is not None:
        after["target"] = current_target
    baseline = write_fixture_run(tmp_path, "before", [before])
    current = write_fixture_run(tmp_path, "after", [after])

    diff = compare_runs(baseline, current, match="strict")

    assert diff.new == []
    assert diff.fixed == []
    assert [(item.id_baseline, item.id_current) for item in diff.still_present] == [
        ("vuln-0001", "vuln-0002")
    ]


_DOMAIN_INFO = {
    "type": "web_application",
    "details": {"target_url": "https://app.example.com"},
    "original": "app.example.com",
}
_URL_INFO = {**_DOMAIN_INFO, "original": "https://app.example.com"}


@pytest.mark.parametrize(
    ("before_target", "before_info", "after_target", "after_info"),
    [
        ("app.example.com", _DOMAIN_INFO, "https://app.example.com", _URL_INFO),
        ("https://app.example.com", _URL_INFO, "app.example.com", _DOMAIN_INFO),
        ("app.example.com", _URL_INFO, "https://app.example.com/", _URL_INFO),
    ],
)
def test_domain_and_url_spellings_of_one_target_match(
    tmp_path: Path,
    before_target: str,
    before_info: dict[str, Any],
    after_target: str,
    after_info: dict[str, Any],
) -> None:
    kept = sample_finding("vuln-0001", "SQL Injection in get_user", cwe="CWE-89")
    gone = sample_finding("vuln-0002", "CSRF on settings form", file="settings.py", cwe="CWE-352")
    before = write_fixture_run(
        tmp_path,
        "before",
        [{**kept, "target": before_target}, {**gone, "target": before_target}],
        targets_info=[before_info],
    )
    after = write_fixture_run(
        tmp_path, "after", [{**kept, "target": after_target}], targets_info=[after_info]
    )

    diff = compare_runs(before, after)

    assert diff.new == []
    assert [item.title for item in diff.still_present] == ["SQL Injection in get_user"]
    assert [item.title for item in diff.fixed] == ["CSRF on settings form"]
    assert diff.not_rechecked == []


def test_bare_target_that_fits_two_scanned_urls_stays_unresolved(tmp_path: Path) -> None:
    infos = [
        {
            "type": "web_application",
            "details": {"target_url": f"{scheme}://app.example.com"},
            "original": f"{scheme}://app.example.com",
        }
        for scheme in ("http", "https")
    ]
    finding = sample_finding("vuln-0001", "SQL Injection in get_user", cwe="CWE-89")
    before = write_fixture_run(
        tmp_path, "before", [{**finding, "target": "app.example.com"}], targets_info=infos
    )
    after = write_fixture_run(
        tmp_path, "after", [{**finding, "target": "https://app.example.com"}], targets_info=infos
    )

    diff = compare_runs(before, after)

    assert len(diff.new) == 1
    assert diff.still_present == []


def _postman_info(environment: str) -> dict[str, Any]:
    return {
        "type": "api_spec",
        "original": f"postman://1234-abcd?env={environment}",
        "details": {
            "target_spec": "/staging/strix_api_specs/fetched/1234-abcd.postman_collection.json",
            "source": "postman_api",
            "collection_uid": "1234-abcd",
            "environment_uid": environment,
        },
    }


def _spec_file_info(directory: str, original: str = "openapi.json") -> dict[str, Any]:
    return {
        "type": "api_spec",
        "original": original,
        "details": {"target_spec": f"{directory}/openapi.json", "spec_format": "openapi"},
    }


def _with_base_urls(info: dict[str, Any], *base_urls: str) -> dict[str, Any]:
    return {**info, "details": {**info["details"], "base_urls": list(base_urls)}}


@pytest.mark.parametrize("finding_target", [None, "original", "target_spec"])
@pytest.mark.parametrize(
    ("before_info", "after_info", "same_target"),
    [
        (_postman_info("production"), _postman_info("staging"), False),
        (_postman_info("production"), _postman_info("production"), True),
        (_spec_file_info("/work/billing"), _spec_file_info("/work/orders"), False),
        (
            _spec_file_info("/work/billing"),
            _spec_file_info("/work/billing", "./openapi.json"),
            True,
        ),
        (
            _with_base_urls(_spec_file_info("/work/billing"), "https://old.shop.test/v1"),
            _with_base_urls(_spec_file_info("/work/billing"), "https://new.shop.test/v1"),
            False,
        ),
        (
            _with_base_urls(_postman_info("production"), "https://old.shop.test"),
            _with_base_urls(_postman_info("production"), "https://new.shop.test"),
            False,
        ),
        (
            _with_base_urls(
                _spec_file_info("/work/billing"), "https://eu.shop.test", "https://us.shop.test"
            ),
            _with_base_urls(
                _spec_file_info("/work/billing"), "https://us.shop.test/", "https://EU.shop.test"
            ),
            True,
        ),
    ],
    ids=[
        "postman-other-env",
        "postman-same-env",
        "spec-other-dir",
        "spec-same-file",
        "spec-other-host",
        "postman-other-host",
        "spec-same-hosts-reordered",
    ],
)
def test_api_spec_retest_counts_only_for_the_same_resolved_target(
    tmp_path: Path,
    before_info: dict[str, Any],
    after_info: dict[str, Any],
    same_target: bool,
    finding_target: str | None,
) -> None:
    finding = sample_finding("vuln-0001", "SQL Injection in get_user")
    if finding_target == "original":
        finding["target"] = before_info["original"]
    elif finding_target == "target_spec":
        finding["target"] = before_info["details"]["target_spec"]
    before = write_fixture_run(tmp_path, "before", [finding], targets_info=[before_info])
    after = write_fixture_run(tmp_path, "after", [], targets_info=[after_info])

    diff = compare_runs(before, after)

    assert [item.id_baseline for item in diff.fixed] == (["vuln-0001"] if same_target else [])
    assert [item.id_baseline for item in diff.not_rechecked] == (
        [] if same_target else ["vuln-0001"]
    )
    assert diff.scope_narrowed is not same_target
    assert run_diff([str(before), str(after), "--fail-on-new", "high"]) == (0 if same_target else 1)
