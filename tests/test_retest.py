"""Tests for ``--retest``: loading prior findings, task text, verdicts, artifacts."""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.core.inputs import build_root_task
from strix.core.retest import (
    RETEST_FINDINGS_SANDBOX_PATH,
    build_retest_document,
    load_retest_source,
    render_retest_markdown,
    render_retest_section,
    retest_sandbox_files,
    retest_scan_config,
)
from strix.core.runner import _configure_retest
from strix.interface.cli_args import parse_arguments
from strix.report.state import ReportState
from strix.tools.retest import tools as ledger


if TYPE_CHECKING:
    from pathlib import Path


_FINDINGS: list[dict[str, Any]] = [
    {
        "id": "vuln-0001",
        "title": "SQL injection in search",
        "severity": "high",
        "endpoint": "/api/search",
        "method": "GET",
        "target": "https://app.example.test",
        "cwe": "CWE-89",
        "poc_script_code": "curl 'https://app.example.test/api/search?q=1%27%20OR%201=1--'",
    },
    {
        "id": "vuln-0002",
        "title": "Stored XSS | in\ncomments",
        "severity": "medium",
        "endpoint": "/comments",
        "method": "POST",
    },
]


def _run_dir(tmp_path: Path, findings: list[dict[str, Any]] | None = None) -> Path:
    run_dir = tmp_path / "amberowl_runs" / "run-old"
    run_dir.mkdir(parents=True)
    (run_dir / "vulnerabilities.json").write_text(json.dumps(findings or _FINDINGS))
    (run_dir / "run.json").write_text(
        json.dumps(
            {"targets_info": [{"type": "web_application", "original": "https://app.example.test"}]}
        )
    )
    return run_dir


@pytest.fixture(autouse=True)
def _reset_ledger() -> None:
    ledger.configure_retest_ledger(None, [])


def test_run_dir_and_file_forms_load(tmp_path: Path) -> None:
    run_dir = _run_dir(tmp_path)
    from_dir = load_retest_source(run_dir)
    from_file = load_retest_source(run_dir / "vulnerabilities.json")

    assert [f["id"] for f in from_dir.findings] == ["vuln-0001", "vuln-0002"]
    assert from_dir.targets == ["https://app.example.test"]
    assert from_file.findings == from_dir.findings
    assert from_file.targets == from_dir.targets


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("{}", "must hold a list"),
        ("[]", "nothing to re-test"),
        ('[{"title": "x"}]', "needs an id and a title"),
        ('[{"id": "a", "title": "x"}, {"id": "a", "title": "y"}]', "appears twice"),
        ("[1]", "not an object"),
        ("not json", "not valid JSON"),
    ],
)
def test_bad_findings_files_are_rejected(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "vulnerabilities.json"
    path.write_text(content)
    with pytest.raises(ValueError, match=message):
        load_retest_source(path)


def test_missing_path_and_dir_without_findings_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="neither a run directory nor a file"):
        load_retest_source(tmp_path / "nope")
    with pytest.raises(ValueError, match=r"has no vulnerabilities\.json"):
        load_retest_source(tmp_path)


def test_task_lists_findings_on_single_lines(tmp_path: Path) -> None:
    config = retest_scan_config(load_retest_source(_run_dir(tmp_path)))
    task = "\n".join(render_retest_section(config))

    assert "Re-test Mode:" in task
    assert "[vuln-0001] SQL injection in search (HIGH; GET /api/search" in task
    assert "[vuln-0002] Stored XSS | in comments (MEDIUM; POST /comments)" in task
    assert RETEST_FINDINGS_SANDBOX_PATH in task
    assert "record_retest_result" in task
    # The PoC stays in the sandbox file, out of the prompt.
    assert "OR 1=1" not in task


def test_root_task_includes_retest_section(tmp_path: Path) -> None:
    config = retest_scan_config(load_retest_source(_run_dir(tmp_path)))
    task = build_root_task({"targets": [], "user_instructions": "", "retest": config})
    assert "Re-test Mode:" in task
    assert "Re-test Mode:" not in build_root_task({"targets": [], "user_instructions": "x"})


def test_sandbox_file_carries_full_reports(tmp_path: Path) -> None:
    source = load_retest_source(_run_dir(tmp_path))
    [entry] = retest_sandbox_files(source)
    payload = json.loads(entry["content"])

    assert entry["workspace_path"] == RETEST_FINDINGS_SANDBOX_PATH
    assert payload["findings"][0]["poc_script_code"].startswith("curl")
    assert retest_sandbox_files(None) == []


def test_record_result_validates_and_persists(tmp_path: Path) -> None:
    ledger.configure_retest_ledger(tmp_path, ["vuln-0001", "vuln-0002"])

    assert not ledger.record_result("vuln-9999", "fixed", "gone")["success"]
    assert not ledger.record_result("vuln-0001", "patched", "gone")["success"]
    assert not ledger.record_result("vuln-0001", "fixed", "  ")["success"]

    first = ledger.record_result("vuln-0001", "Still_Vulnerable", "payload still dumps rows")
    assert first["success"]
    assert "new_report_id" in first["message"]
    assert first["remaining_without_verdict"] == ["vuln-0002"]

    second = ledger.record_result(
        "vuln-0001", "still_vulnerable", "payload still dumps rows", "vuln-0007"
    )
    assert second["replaced_status"] == "still_vulnerable"

    stored = json.loads((tmp_path / "retest_results.json").read_text())
    assert stored["vuln-0001"]["new_report_id"] == "vuln-0007"

    # A resume reloads the verdicts, dropping ids no longer being re-tested.
    ledger.configure_retest_ledger(tmp_path, ["vuln-0002"])
    assert ledger.get_retest_results() == {}
    ledger.configure_retest_ledger(tmp_path, ["vuln-0001", "vuln-0002"])
    assert ledger.get_retest_results()["vuln-0001"]["status"] == "still_vulnerable"


def test_outside_retest_mode_nothing_can_be_recorded() -> None:
    result = ledger.record_result("vuln-0001", "fixed", "gone")
    assert not result["success"]
    assert "not a re-test" in result["error"]


async def test_tool_records_caller_identity(tmp_path: Path) -> None:
    ledger.configure_retest_ledger(tmp_path, ["vuln-0001"])
    ctx = ToolContext(
        context={"agent_id": "a1", "coordinator": SimpleNamespace(names={"a1": "SQLi Agent"})},
        tool_name=ledger.record_retest_result.name,
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    raw: str = await ledger.record_retest_result.on_invoke_tool(
        ctx,
        json.dumps({"finding_id": "vuln-0001", "status": "fixed", "evidence": "400 now"}),
    )
    assert json.loads(raw)["success"]
    assert ledger.get_retest_results()["vuln-0001"]["agent_name"] == "SQLi Agent"


def test_document_counts_and_marks_missing_verdicts(tmp_path: Path) -> None:
    config = retest_scan_config(load_retest_source(_run_dir(tmp_path)))
    document = build_retest_document(
        config, {"vuln-0001": {"status": "fixed", "evidence": "param now bound | escaped"}}
    )

    assert document is not None
    assert document["summary"]["fixed"] == 1
    assert document["summary"]["not_retested"] == 1
    assert [row["status"] for row in document["findings"]] == ["fixed", "not_retested"]

    markdown = render_retest_markdown(document)
    assert "# Re-test Results" in markdown
    assert "param now bound \\| escaped" in markdown
    assert "Stored XSS \\| in comments" in markdown
    assert build_retest_document(None, {}) is None


def test_configure_retest_gates_the_tool(tmp_path: Path) -> None:
    config = retest_scan_config(load_retest_source(_run_dir(tmp_path)))
    tools = _configure_retest({"retest": config}, tmp_path)
    assert [tool.name for tool in tools] == ["record_retest_result"]
    assert ledger.record_result("vuln-0002", "fixed", "gone")["success"]

    assert _configure_retest({}, tmp_path) == []
    assert not ledger.record_result("vuln-0002", "fixed", "gone")["success"]


def test_report_state_writes_retest_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    config = retest_scan_config(load_retest_source(_run_dir(tmp_path)))
    ledger.configure_retest_ledger(tmp_path / "state", ["vuln-0001", "vuln-0002"])
    ledger.record_result("vuln-0002", "not_reproducible", "comments feature removed")

    state = ReportState(run_name="retest-run")
    state.set_scan_config({"run_name": "retest-run", "retest": config})
    state.final_scan_result = "# Executive Summary\n\nRe-tested two findings."
    state.save_run_data(mark_complete=True)

    run_dir = state.get_run_dir()
    document = json.loads((run_dir / "retest.json").read_text())
    assert document["summary"]["not_reproducible"] == 1
    assert document["summary"]["not_retested"] == 1
    report = (run_dir / "penetration_test_report.md").read_text()
    assert "Re-tested two findings." in report
    assert "| vuln-0002 |" in report


def test_report_state_without_retest_writes_no_retest_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="plain-run")
    state.set_scan_config({"run_name": "plain-run"})
    state.save_run_data(mark_complete=True)
    assert not (state.get_run_dir() / "retest.json").exists()


def test_cli_retest_uses_prior_targets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_dir = _run_dir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "--retest", str(run_dir)])
    args = parse_arguments()

    assert args.target == ["https://app.example.test"]
    assert args.retest_path == str(run_dir.resolve())
    assert [f["id"] for f in args.retest_source.findings] == ["vuln-0001", "vuln-0002"]


def test_cli_retest_explicit_target_wins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_dir = _run_dir(tmp_path)
    monkeypatch.setattr(
        sys, "argv", ["strix", "-n", "-t", "https://staging.example.test", "--retest", str(run_dir)]
    )
    assert parse_arguments().target == ["https://staging.example.test"]


def test_cli_retest_without_any_target_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    findings = tmp_path / "vulnerabilities.json"
    findings.write_text(json.dumps(_FINDINGS))
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "--retest", str(findings)])
    with pytest.raises(SystemExit):
        parse_arguments()


def test_corrupt_retest_ledger_is_kept_aside(tmp_path: Path) -> None:
    (tmp_path / "retest_results.json").write_text("{not json", encoding="utf-8")
    ledger.configure_retest_ledger(tmp_path, ["vuln-0001"])
    assert ledger.get_retest_results() == {}
    assert (tmp_path / "retest_results.json.corrupt").read_text(encoding="utf-8") == "{not json"
