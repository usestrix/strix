"""Re-test mode: verify the findings of an earlier run instead of hunting anew.

``--retest PATH`` points at an earlier run directory (or its
``vulnerabilities.json``). The prior findings are listed in the root task by
id, title, severity, and location, the full reports (PoC included) are placed
in the sandbox at ``RETEST_FINDINGS_SANDBOX_PATH``, and agents record one
verdict per finding with ``record_retest_result``. The verdicts end up in
``retest.json`` and in the final report.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast


if TYPE_CHECKING:
    from collections.abc import Sequence


RETEST_DIR_SANDBOX_PATH = "/workspace/.strix/retest"
RETEST_FINDINGS_SANDBOX_PATH = f"{RETEST_DIR_SANDBOX_PATH}/findings.json"
RETEST_FILENAME = "retest.json"

RETEST_STATUSES: tuple[str, ...] = (
    "fixed",
    "still_vulnerable",
    "not_reproducible",
    "inconclusive",
)

CHECK_STATUS_LABELS = {
    "unchanged": "unchanged",
    "new": "new",
    "not_compared": "not compared",
    "gone": "no longer present",
    "fixed": "fixed",
}

_MAX_FINDINGS = 200
_SUMMARY_FIELDS = ("id", "title", "severity", "endpoint", "method", "target", "cwe", "cve")
_MAX_SUMMARY_CHARS = 300


@dataclass
class RetestSource:
    """Findings to re-test and what the earlier run knew about its targets."""

    path: str
    findings: list[dict[str, Any]]
    targets: list[str] = field(default_factory=list[str])
    # Results of the fixed checks, None when the earlier run had none.
    checks: dict[str, Any] | None = None


def as_mapping(value: object) -> dict[str, Any] | None:
    """A JSON object as a str-keyed dict, or None for anything else."""
    if not isinstance(value, dict):
        return None
    mapping = cast("dict[object, Any]", value)
    return {str(key): item for key, item in mapping.items()}


def as_list(value: object) -> list[Any]:
    """A JSON array as a list, or an empty list for anything else."""
    if not isinstance(value, list):
        return []
    return list(cast("Sequence[Any]", value))


def _single_line(value: Any) -> str:
    text = " ".join(str(value).split())
    text = "".join(char for char in text if ord(char) >= 0x20 and ord(char) != 0x7F)
    return text[:_MAX_SUMMARY_CHARS]


def _read_json(path: Path, what: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"cannot read {what} '{path}': {error}") from error
    except json.JSONDecodeError as error:
        raise ValueError(f"{what} '{path}' is not valid JSON: {error}") from error


def _prior_targets(run_dir: Path) -> list[str]:
    run_json = run_dir / "run.json"
    if not run_json.is_file():
        return []
    try:
        record = _read_json(run_json, "run.json")
    except ValueError:
        return []
    targets: list[str] = []
    for raw in as_list((as_mapping(record) or {}).get("targets_info")):
        original = (as_mapping(raw) or {}).get("original")
        if isinstance(original, str) and original.strip():
            targets.append(original.strip())
    return targets


def load_retest_source(raw_path: str | Path) -> RetestSource:
    """Load the findings of an earlier run.

    Accepts a run directory (reads ``vulnerabilities.json`` and, for the
    targets, ``run.json``) or a ``vulnerabilities.json`` file. Raises
    ``ValueError`` with a user-facing message on any problem.
    """
    path = Path(raw_path).expanduser().resolve()
    if path.is_dir():
        run_dir = path
        findings_path = path / "vulnerabilities.json"
        if not findings_path.is_file():
            raise ValueError(f"'{path}' has no vulnerabilities.json")
    elif path.is_file():
        run_dir = path.parent
        findings_path = path
    else:
        raise ValueError(f"'{path}' is neither a run directory nor a file")

    data = _read_json(findings_path, "findings file")
    entries = as_list(data)
    if not isinstance(data, list):
        raise ValueError(f"'{findings_path}' must hold a list of findings")  # noqa: TRY004
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(entries):
        finding = as_mapping(raw)
        if finding is None:
            raise ValueError(f"'{findings_path}': finding #{index + 1} is not an object")
        finding_id = str(finding.get("id") or "").strip()
        if not finding_id or not str(finding.get("title") or "").strip():
            raise ValueError(f"'{findings_path}': finding #{index + 1} needs an id and a title")
        if finding_id in seen:
            raise ValueError(f"'{findings_path}': finding id '{finding_id}' appears twice")
        seen.add(finding_id)
        findings.append(finding)
    if not findings:
        raise ValueError(f"'{findings_path}' lists no findings; there is nothing to re-test")
    if len(findings) > _MAX_FINDINGS:
        raise ValueError(f"at most {_MAX_FINDINGS} findings can be re-tested in one run")
    # Imported here: the checks use tools that import this module.
    from strix.core.checks.compare import read_earlier  # noqa: PLC0415

    return RetestSource(
        path=str(path),
        findings=findings,
        targets=_prior_targets(run_dir),
        checks=read_earlier(run_dir, findings),
    )


def summarize_retest_findings(findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Compact, single-line description of each finding, safe for the prompt."""
    summaries: list[dict[str, str]] = []
    for finding in findings:
        summary = {
            name: _single_line(finding[name])
            for name in _SUMMARY_FIELDS
            if finding.get(name) not in (None, "")
        }
        summaries.append(summary)
    return summaries


def retest_scan_config(source: RetestSource | None) -> dict[str, Any] | None:
    """The secret-free ``scan_config["retest"]`` entry for a re-test run."""
    if source is None:
        return None
    config: dict[str, Any] = {
        "source": source.path,
        "findings": summarize_retest_findings(source.findings),
    }
    if source.checks:
        config["checks"] = source.checks
    return config


def retest_sandbox_files(source: RetestSource | None) -> list[dict[str, Any]]:
    """``extra_files`` entries that place the full prior reports in the sandbox."""
    if source is None:
        return []
    payload = {"source": source.path, "findings": source.findings}
    return [
        {
            "workspace_path": RETEST_FINDINGS_SANDBOX_PATH,
            "content": json.dumps(payload, indent=2, ensure_ascii=False, default=str).encode(
                "utf-8"
            ),
        }
    ]


def _finding_line(entry: dict[str, Any]) -> str:
    location = " ".join(
        str(part) for part in (entry.get("method", ""), entry.get("endpoint", "")) if part
    )
    details = [str(entry.get("severity", "")).upper() or "UNRATED"]
    if location:
        details.append(location)
    if entry.get("target"):
        details.append(f"target {entry['target']}")
    if entry.get("cwe"):
        details.append(str(entry["cwe"]))
    return f"  - [{entry.get('id', '?')}] {entry.get('title', '')} ({'; '.join(details)})"


def render_retest_section(retest: Any) -> list[str]:
    """Root-task lines that turn the scan into a re-test of earlier findings."""
    findings = _retest_findings(retest)
    if not findings:
        return []
    lines = [
        "\n\nRe-test Mode:",
        f"- This run re-tests {len(findings)} finding(s) from an earlier scan. Verify each "
        "one; do not start a broad new assessment unless the user's instructions ask "
        "for one.",
        f"- The full earlier reports, with proof-of-concept and evidence, are in "
        f"{RETEST_FINDINGS_SANDBOX_PATH}. Read them and reproduce each finding the way "
        "it was reported, then try obvious variants of the fix (other parameters, "
        "encodings, methods, roles) before you call it fixed.",
        "- Record exactly one verdict per finding with record_retest_result: "
        "fixed (the reported attack and its variants fail), still_vulnerable (you "
        "reproduced it), not_reproducible (the precondition or endpoint is gone, so it "
        "cannot be tested as reported), or inconclusive (you could not reach a verdict; "
        "say why). Give the evidence for each verdict.",
        "- For a finding that is still vulnerable, also file it again with the "
        "vulnerability report tool, mentioning the earlier id, so it is in this run's "
        "findings.",
        "- Findings to re-test:",
    ]
    lines.extend(_finding_line(entry) for entry in findings)
    lines.append(
        "- Before you finish, every finding above must have a verdict; one without a "
        "verdict is reported as not re-tested."
    )
    return lines


def _retest_findings(retest: Any) -> list[dict[str, Any]]:
    findings = (as_mapping(raw) for raw in as_list((as_mapping(retest) or {}).get("findings")))
    return [finding for finding in findings if finding is not None]


def build_retest_document(
    retest: Any, results: dict[str, dict[str, Any]], checks: list[dict[str, str]] | None = None
) -> dict[str, Any] | None:
    """Assemble ``retest.json``: every earlier finding with its verdict.

    ``checks`` are the rows of :func:`strix.core.checks.compare.compare`.
    """
    findings = _retest_findings(retest)
    if not findings:
        return None
    rows: list[dict[str, Any]] = []
    counts = dict.fromkeys((*RETEST_STATUSES, "not_retested"), 0)
    for entry in findings:
        finding_id = str(entry.get("id", ""))
        result = results.get(finding_id)
        status = str(result["status"]) if result else "not_retested"
        counts[status] = counts.get(status, 0) + 1
        row: dict[str, Any] = {
            "id": finding_id,
            "title": entry.get("title", ""),
            "severity": entry.get("severity", ""),
            "status": status,
        }
        if result:
            for key in ("evidence", "new_report_id", "agent_id", "agent_name", "recorded_at"):
                if result.get(key):
                    row[key] = result[key]
        rows.append(row)
    source = (as_mapping(retest) or {}).get("source", "")
    document: dict[str, Any] = {"source": str(source), "summary": counts, "findings": rows}
    if checks:
        document["checks"] = {"summary": summarize_checks(checks), "items": checks}
    return document


def summarize_checks(rows: list[dict[str, str]]) -> dict[str, int]:
    """How many rows of the fixed checks have each status."""
    statuses = [row["status"] for row in rows]
    return {status: statuses.count(status) for status in CHECK_STATUS_LABELS}


def reported_checks(document: dict[str, Any]) -> list[dict[str, Any]]:
    """The rows of the fixed checks that belong into a report.

    Only what a check proves by itself. The rest is for an agent to confirm and becomes a
    finding then. Rows without a comparison stay in ``retest.json`` and the web page.
    """
    checks = as_mapping(document.get("checks")) or {}
    rows = (as_mapping(raw) or {} for raw in as_list(checks.get("items")))
    return [row for row in rows if row.get("proven") and row.get("status") != "not_compared"]


def render_retest_markdown(document: dict[str, Any] | None) -> str:
    """The "Re-test Results" section of the final report."""
    if not document:
        return ""
    summary: dict[str, Any] = document.get("summary") or {}
    lines = [
        "# Re-test Results",
        "",
        f"Source: `{document.get('source', '')}`",
        "",
        ", ".join(f"{name.replace('_', ' ')}: {count}" for name, count in summary.items()),
        "",
        "| ID | Title | Severity | Status | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ]
    rows: list[dict[str, Any]] = document.get("findings") or []
    for row in rows:
        evidence = _single_line(row.get("evidence", "")).replace("|", "\\|")
        title = _single_line(row.get("title", "")).replace("|", "\\|")
        lines.append(
            f"| {row.get('id', '')} | {title} | {str(row.get('severity', '')).upper()} "
            f"| {row.get('status', '')} | {evidence} |"
        )
    if checks := reported_checks(document):
        lines += [
            "",
            "## Basic Checks Compared With the Earlier Scan",
            "",
            "| Check | Result | Status |",
            "| --- | --- | --- |",
        ]
        for row in checks:
            item = _single_line(row.get("item", "")).replace("|", "\\|")
            status = CHECK_STATUS_LABELS.get(str(row.get("status")), "")
            lines.append(f"| {_single_line(row.get('check', ''))} | {item} | {status} |")
    return "\n".join(lines) + "\n"
