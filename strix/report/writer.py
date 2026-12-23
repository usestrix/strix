# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""Artifact writers for Strix scan reports."""

from __future__ import annotations

import csv
import io
import json
import logging
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from pygments.lexers import PythonLexer, get_lexer_by_name, guess_lexer
from pygments.lexers.special import TextLexer
from pygments.util import ClassNotFound

from strix.core.found_secrets import redact_for_report
from strix.core.paths import run_record_path
from strix.core.retest import RETEST_FILENAME, as_list, as_mapping
from strix.report.attack_chains import ATTACK_CHAINS_FILENAME
from strix.report.compliance import COMPLIANCE_FILENAME, map_finding, owasp_label
from strix.report.cvss_rating import cvss_ratings, rationale_markdown
from strix.report.machine_evidence import describe_item, verified_items
from strix.tools.chaining.capabilities import describe as describe_grants


if TYPE_CHECKING:
    from pygments.lexer import Lexer

logger = logging.getLogger(__name__)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_FENCE_RE = re.compile(r"^```([^\n`]*)\r?\n(.*?)\r?\n?```$", re.DOTALL)
_BACKTICK_RUN = re.compile(r"`+")


def csv_safe(value: object) -> str:
    """Return ``value`` as a CSV cell a spreadsheet will not treat as a formula.

    Excel, LibreOffice and Sheets evaluate a cell whose first character is one of
    ``= + - @``, tab or carriage return. The :mod:`csv` module quotes CSV syntax
    but has no notion of formula triggers, so such a value reaches the cell intact
    and is executed on open (CWE-1236). Vulnerability titles quote text from the
    scanned target, which is exactly the attacker-influenced input this guards
    against.

    Prefixing with an apostrophe is the standard mitigation (OWASP): the rest of
    the cell is kept as literal text instead of being evaluated. Excel shows the
    apostrophe when it opens a ``.csv`` directly, which is cosmetic — the point is
    that nothing runs.
    """
    text = str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def safe_fence(content: str) -> str:
    """Return a backtick fence that ``content`` cannot break out of.

    Per CommonMark a fenced code block is closed only by a run of backticks at
    least as long as the opening fence. LLM-authored, attacker-influenced values
    (PoC scripts, code snippets) may contain their own ``` runs, so we open with
    a fence one backtick longer than the longest run inside ``content`` (never
    fewer than three). Everything in ``content`` then renders verbatim.
    """
    longest = max((len(m.group()) for m in _BACKTICK_RUN.finditer(content)), default=0)
    return "`" * max(3, longest + 1)


# Raw HTML starts with ``<`` followed by a tag name, ``/``, ``!`` (comments,
# CDATA) or ``?`` (processing instructions). Autolinks stay intact.
_HTML_START_RE = re.compile(r"<(?=[A-Za-z/!?])")
_AUTOLINK_RE = re.compile(r"<(?:https?|mailto):[^\s<>]*>")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_FENCE_LANG_RE = re.compile(r"^[\w+#.-]{1,32}$")


def _escape_html_outside_code_spans(line: str) -> str:
    out: list[str] = []
    pos = 0
    while pos < len(line):
        tick = line.find("`", pos)
        prose = line[pos:] if tick == -1 else line[pos:tick]
        out.append(_escape_html_prose(prose))
        if tick == -1:
            break
        run = _BACKTICK_RUN.match(line, tick)
        assert run is not None
        closing = re.compile(r"(?<!`)" + run.group() + r"(?!`)").search(line, run.end())
        if closing is None:
            out.append(run.group())
            pos = run.end()
            continue
        out.append(line[tick : closing.end()])
        pos = closing.end()
    return "".join(out)


def _escape_html_prose(text: str) -> str:
    parts: list[str] = []
    pos = 0
    for link in _AUTOLINK_RE.finditer(text):
        parts.append(_HTML_START_RE.sub("&lt;", text[pos : link.start()]))
        parts.append(link.group())
        pos = link.end()
    parts.append(_HTML_START_RE.sub("&lt;", text[pos:]))
    return "".join(parts)


def neutralize_html(markdown: str) -> str:
    """Escape raw HTML in agent-written Markdown, leaving code untouched.

    Finding text quotes the scanned target (attacker-influenced) and is rendered
    by Markdown viewers, IDE previews and code-scanning UIs, some of which pass
    raw HTML through. Every ``<`` that would open a tag, comment or processing
    instruction becomes ``&lt;``. Fenced code blocks and inline code spans are
    left as they are, since their content already renders literally, and so are
    autolinks such as ``<https://example.com>``.
    """
    out: list[str] = []
    fence: str | None = None
    for line in markdown.split("\n"):
        if fence is not None:
            out.append(line)
            stripped = line.strip()
            if stripped.startswith(fence[0] * len(fence)) and not stripped.strip(fence[0]):
                fence = None
            continue
        opener = _FENCE_OPEN_RE.match(line)
        if opener and not (opener.group(1)[0] == "`" and "`" in line[opener.end() :]):
            fence = opener.group(1)
            out.append(line)
            continue
        out.append(_escape_html_outside_code_spans(line))
    return "\n".join(out)


def md_inline(value: object) -> str:
    """Render ``value`` on one Markdown line.

    Used for the title and the ``**Label:** value`` header fields. Line breaks
    are collapsed, so a value cannot add its own ``**Severity:**`` line or a
    heading, and raw HTML is escaped.
    """
    return _escape_html_prose(" ".join(str(value).split()))


def md_code_span(value: object) -> str:
    """Wrap ``value`` in an inline code span it cannot close early."""
    text = " ".join(str(value).split())
    longest = max((len(m.group()) for m in _BACKTICK_RUN.finditer(text)), default=0)
    ticks = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def fence_language(language: str | None) -> str:
    """Return a code-fence info string, or ``""`` when ``language`` is unsafe."""
    return language if language and _FENCE_LANG_RE.match(language) else ""


def parse_fenced_code(raw: str) -> tuple[str | None, str]:
    """Split an optionally fenced code string into ``(language, code)``.

    Agent-generated code fields (e.g. ``poc_script_code``) are stored wrapped in
    a markdown fence carrying the language, like ``` ```python\n...\n``` ```.
    Return the fence's language tag and the inner code, or ``(None, raw)`` when
    the value isn't fenced.
    """
    match = _FENCE_RE.match(raw.strip())
    if not match:
        return None, raw
    info = match.group(1).strip()
    language = info.split()[0] if info else None
    return (language or None), match.group(2)


def resolve_lexer(language: str | None, code: str) -> Lexer:
    """Pick a pygments lexer for ``code``.

    Prefer the explicit fence ``language`` when it names a known lexer, otherwise
    auto-detect from the source. Fall back to Python when detection is
    inconclusive, since legacy (unfenced) PoC scripts are Python.
    """
    if language:
        try:
            return get_lexer_by_name(language)
        except ClassNotFound:
            pass
    try:
        lexer = guess_lexer(code)
    except ClassNotFound:
        return cast("Lexer", PythonLexer())
    # ``guess_lexer`` returns the plain-text lexer when it can't detect anything.
    if isinstance(lexer, TextLexer):
        return cast("Lexer", PythonLexer())
    return lexer


def guess_language_name(code: str) -> str:
    """Return a markdown fence tag for ``code``, defaulting to ``python`` when
    auto-detection is inconclusive."""
    try:
        lexer = guess_lexer(code)
    except ClassNotFound:
        return "python"
    if isinstance(lexer, TextLexer) or not lexer.aliases:
        return "python"
    return str(lexer.aliases[0])


def read_run_record(run_dir: Path) -> dict[str, Any]:
    path = run_record_path(run_dir)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"run.json at {path} is unreadable: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"run.json at {path} is not an object")
    return data


def write_run_record(run_dir: Path, run_record: dict[str, Any]) -> None:
    atomic_write_text(
        run_record_path(run_dir),
        json.dumps(run_record, ensure_ascii=False, indent=2, default=str),
    )


def write_executive_report(run_dir: Path, final_scan_result: str) -> None:
    path = run_dir / "penetration_test_report.md"
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    # Redacted before escaping, which could otherwise split up a credential.
    text = neutralize_html(redact_for_report(final_scan_result))
    atomic_write_text(
        path, f"# Security Penetration Test Report\n\n**Generated:** {generated}\n\n{text}\n"
    )
    logger.info("Saved final penetration test report to: %s", path)


def write_retest(run_dir: Path, document: dict[str, Any]) -> None:
    """Write ``retest.json``: the verdict for every re-tested finding."""
    atomic_write_text(
        run_dir / RETEST_FILENAME,
        json.dumps(document, ensure_ascii=False, indent=2, default=str),
    )


def write_compliance(run_dir: Path, document: dict[str, Any]) -> None:
    """Write ``compliance.json``: findings mapped to OWASP Top 10 and CWE Top 25."""
    atomic_write_text(
        run_dir / COMPLIANCE_FILENAME,
        json.dumps(document, ensure_ascii=False, indent=2, default=str),
    )


def write_attack_chains(run_dir: Path, document: dict[str, Any]) -> None:
    """Write ``attack_chains.json``: findings that combine into larger attacks."""
    atomic_write_text(
        run_dir / ATTACK_CHAINS_FILENAME,
        json.dumps(document, ensure_ascii=False, indent=2, default=str),
    )


def write_authz_matrix(run_dir: Path, entries: list[dict[str, Any]]) -> None:
    """Write ``authz_matrix.json``: diff_replay verdicts, one entry per request."""
    atomic_write_text(
        run_dir / "authz_matrix.json",
        json.dumps(entries, ensure_ascii=False, indent=2, default=str),
    )


def write_anomalies(run_dir: Path, entries: list[dict[str, Any]]) -> None:
    """Write ``anomalies.json``: probe_anomalies results, one entry per request."""
    atomic_write_text(
        run_dir / "anomalies.json",
        json.dumps(entries, ensure_ascii=False, indent=2, default=str),
    )


def write_app_model(run_dir: Path, invariants: list[dict[str, Any]]) -> None:
    """Write ``app_model.json``: the business rules agents recorded for the target."""
    atomic_write_text(
        run_dir / "app_model.json",
        json.dumps(invariants, ensure_ascii=False, indent=2, default=str),
    )


def write_vulnerabilities(
    run_dir: Path,
    vulnerability_reports: list[dict[str, Any]],
    saved_vuln_ids: set[str],
) -> int:
    vuln_dir = run_dir / "vulnerabilities"
    vuln_dir.mkdir(exist_ok=True)

    new_reports = [r for r in vulnerability_reports if r["id"] not in saved_vuln_ids]

    for report in new_reports:
        atomic_write_text(
            vuln_dir / f"{report['id']}.md",
            render_vulnerability_md(report),
        )
        saved_vuln_ids.add(report["id"])

    sorted_reports = sorted(
        vulnerability_reports,
        key=lambda r: (_SEVERITY_ORDER.get(r["severity"], 5), r["timestamp"]),
    )
    csv_path = run_dir / "vulnerabilities.csv"
    csv_buf = io.StringIO()
    fieldnames = ["id", "title", "severity", "timestamp", "file", "recommendation"]
    csv_writer = csv.DictWriter(csv_buf, fieldnames=fieldnames, lineterminator="\r\n")
    csv_writer.writeheader()
    for report in sorted_reports:
        csv_writer.writerow(
            {
                "id": csv_safe(report["id"]),
                "title": csv_safe(report["title"]),
                "severity": csv_safe(report["severity"].upper()),
                "timestamp": csv_safe(report["timestamp"]),
                "file": csv_safe(f"vulnerabilities/{report['id']}.md"),
                "recommendation": csv_safe(report.get("remediation_summary") or ""),
            },
        )
    atomic_write_text(csv_path, csv_buf.getvalue())

    atomic_write_text(
        run_dir / "vulnerabilities.json",
        json.dumps(vulnerability_reports, ensure_ascii=False, indent=2, default=str),
    )

    if new_reports:
        logger.info(
            "Saved %d new vulnerability report(s) to: %s",
            len(new_reports),
            vuln_dir,
        )
    logger.info("Updated vulnerability index: %s", csv_path)
    return len(new_reports)


def atomic_write_text(path: Path, payload: str) -> None:
    """Write *payload* to *path* via a sibling temp file and an atomic rename.

    ``newline=""`` disables newline translation so *payload* lands byte-for-byte:
    the CSV index carries its own ``\\r\\n`` terminators, which text mode would turn
    into ``\\r\\r\\n`` on Windows.
    """
    # Every report artifact goes through here: a stored credential an agent
    # pasted into a finding or note is masked before it touches disk.
    payload = redact_for_report(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="",
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as tmp:
        tmp.write(payload)
        tmp_path = Path(tmp.name)
    tmp_path.replace(path)


def finding_facts(report: dict[str, Any]) -> list[tuple[str, str]]:
    """``[(label, value)]`` for every short fact a finding carries, plain text."""
    dep_meta: dict[str, Any] = report.get("dependency_metadata") or {}
    metadata: list[tuple[str, Any]] = [
        ("Target", report.get("target")),
        ("Package", dep_meta.get("package_name")),
        ("Ecosystem", dep_meta.get("package_ecosystem")),
        ("Installed Version", dep_meta.get("installed_version")),
        ("Fixed Version", dep_meta.get("fixed_version")),
        ("Introduced By", dep_meta.get("introduced_by")),
        ("Dependency Chain", dep_meta.get("dependency_path")),
        ("Endpoint", report.get("endpoint")),
        ("Method", report.get("method")),
        ("CVE", report.get("cve")),
        ("CWE", report.get("cwe")),
    ]
    cvss = report.get("cvss")
    metadata.extend(cvss_ratings(report))
    advisory_cvss = dep_meta.get("advisory_cvss")
    if advisory_cvss is not None and advisory_cvss != cvss:
        metadata.append(("Advisory CVSS (reference, not demonstrated)", advisory_cvss))
    if dep_meta.get("contextual_cvss_vector"):
        metadata.append(("Potential CVSS Vector", dep_meta["contextual_cvss_vector"]))
    if proven := dep_meta.get("demonstrated_by"):
        metadata.append(("Exploitation Demonstrated In", ", ".join(map(str, proven))))
    if owasp := owasp_label(map_finding(report)["owasp_top10_2021"]):
        metadata.append(("OWASP Top 10 (2021)", owasp))
    if report.get("confidence"):
        metadata.append(("Confidence", str(report["confidence"]).title()))
    if report.get("fix_effort"):
        metadata.append(("Fix Effort", str(report["fix_effort"]).title()))
    if gains := describe_grants(report.get("grants")):
        metadata.append(("Attacker Gains", gains))
    metadata.append(("Recommendation", report.get("remediation_summary")))
    return [(label, str(value)) for label, value in metadata if value]


def render_vulnerability_md(report: dict[str, Any]) -> str:  # noqa: PLR0912, PLR0915
    lines: list[str] = [
        f"# {md_inline(report.get('title') or 'Untitled Vulnerability')}\n",
        f"**ID:** {md_inline(report.get('id', 'unknown'))}",
        f"**Severity:** {md_inline(str(report.get('severity', 'unknown')).upper())}",
        f"**Found:** {md_inline(report.get('timestamp', 'unknown'))}",
    ]
    lines.extend(f"**{label}:** {md_inline(value)}" for label, value in finding_facts(report))
    dep_meta: dict[str, Any] = report.get("dependency_metadata") or {}

    lines.append("")
    lines.append("## Description\n")
    lines.append(report.get("description") or "No description provided.")
    lines.append("")

    if report.get("evidence"):
        lines.append("## Evidence\n")
        lines.append(str(report["evidence"]))
        lines.append("")

    if checked := verified_items(report):
        lines.append("## Machine-checked evidence\n")
        lines.extend(f"- {describe_item(item)}" for item in checked)
        lines.append("")

    if report.get("impact"):
        lines.append("## Impact\n")
        lines.append(str(report["impact"]))
        lines.append("")

    if report.get("counterevidence"):
        lines.append("## Counterevidence\n")
        lines.append(str(report["counterevidence"]))
        lines.append("")

    if report.get("confidence_rationale"):
        lines.append("## Confidence Rationale\n")
        lines.append(str(report["confidence_rationale"]))
        lines.append("")

    if report.get("severity_change_conditions"):
        lines.append("## What Would Change This Severity\n")
        lines.append(str(report["severity_change_conditions"]))
        lines.append("")

    if rationale := rationale_markdown(report):
        lines.append(f"## CVSS {report.get('cvss_version')} Rationale\n")
        lines.append(rationale)
        lines.append("")

    if report.get("technical_analysis"):
        lines.append("## Technical Analysis\n")
        lines.append(str(report["technical_analysis"]))
        lines.append("")

    if dep_meta.get("contextual_cvss_reasoning"):
        lines.append("## Potential CVSS\n")
        lines.append(str(dep_meta["contextual_cvss_reasoning"]))
        lines.append("")

    if report.get("poc_description") or report.get("poc_script_code"):
        lines.append("## Proof of Concept\n")
        if report.get("poc_description"):
            lines.append(str(report["poc_description"]))
            lines.append("")
        if report.get("poc_script_code"):
            language, code = parse_fenced_code(str(report["poc_script_code"]))
            fence_lang = fence_language(language or guess_language_name(code))
            fence = safe_fence(code)
            lines.append(f"{fence}{fence_lang}")
            lines.append(code)
            lines.append(fence)
            lines.append("")

    if report.get("code_locations"):
        lines.append("## Code Analysis\n")
        for i, loc in enumerate(report["code_locations"]):
            file_ref = loc.get("file", "unknown")
            line_ref = ""
            if loc.get("start_line") is not None:
                if loc.get("end_line") and loc["end_line"] != loc["start_line"]:
                    start, end = md_inline(loc["start_line"]), md_inline(loc["end_line"])
                    line_ref = f" (lines {start}-{end})"
                else:
                    line_ref = f" (line {md_inline(loc['start_line'])})"
            lines.append(f"**Location {i + 1}:** {md_code_span(file_ref)}{line_ref}")
            if loc.get("label"):
                lines.append(f"  {md_inline(loc['label'])}")
            if loc.get("snippet"):
                snippet = str(loc["snippet"])
                fence = safe_fence(snippet)
                lines.append(f"  {fence}")
                lines.extend(f"  {ln}" for ln in snippet.splitlines())
                lines.append(f"  {fence}")
            if loc.get("fix_before") or loc.get("fix_after"):
                lines.append("\n  **Suggested Fix:**")
                diff = [f"- {ln}" for ln in str(loc.get("fix_before") or "").splitlines()]
                diff += [f"+ {ln}" for ln in str(loc.get("fix_after") or "").splitlines()]
                diff_fence = safe_fence("\n".join(diff))
                lines.append(f"{diff_fence}diff")
                lines.extend(diff)
                lines.append(diff_fence)
            lines.append("")

    lines.extend(render_affected_locations(report))

    if report.get("remediation_steps"):
        lines.append("## Remediation\n")
        lines.append(str(report["remediation_steps"]))
        lines.append("")

    if report.get("fix_verification"):
        lines.append("## Fix Verification\n")
        lines.append(str(report["fix_verification"]))
        lines.append("")

    if report.get("assumptions"):
        lines.append("## Assumptions\n")
        lines.append(str(report["assumptions"]))
        lines.append("")

    lines.extend(render_update_history(report.get("update_history")))

    return neutralize_html("\n".join(lines))


def _location_label(loc: dict[str, Any]) -> str:
    where = " ".join(str(loc[k]) for k in ("method", "endpoint") if loc.get(k))
    return where or str(loc.get("target") or "unspecified location")


def render_affected_locations(report: dict[str, Any]) -> list[str]:
    """Every place this root cause was found: the original one, then those merged in."""
    merged = [loc for raw in as_list(report.get("affected_locations")) if (loc := as_mapping(raw))]
    if not merged:
        return []
    locations = [{key: report.get(key) for key in ("endpoint", "method", "target")}, *merged]
    lines = [
        "## Affected Locations\n",
        f"The same root cause was found at {len(locations)} locations; "
        "one fix covers all of them.\n",
    ]
    for i, loc in enumerate(locations, start=1):
        title = f" — {md_inline(loc['title'])}" if loc.get("title") else ""
        label = _location_label(loc)
        if i == 1:
            title = " (original finding)"
            if label == "unspecified location":
                label = "location described above"
        lines.append(f"{i}. {md_code_span(label)}{title}")
        files = [
            str(code["file"])
            for raw in as_list(loc.get("code_locations"))
            if (code := as_mapping(raw)) and code.get("file")
        ]
        if files:
            lines.append(f"   - Code: {', '.join(md_code_span(f) for f in files)}")
        if loc.get("evidence"):
            lines.append(f"   - Evidence: {md_inline(str(loc['evidence'])[:300])}")
    lines.append("")
    return lines


def render_update_history(history: Any) -> list[str]:
    """Render the audit trail of every revision a report has received."""
    if not isinstance(history, list):
        return []
    entries: list[dict[str, Any]] = [
        cast("dict[str, Any]", e) for e in history if isinstance(e, dict)
    ]
    if not entries:
        return []

    lines = ["## Update History\n"]
    for entry in entries:
        author = str(entry.get("agent_name") or entry.get("agent_id") or "an agent")
        raw_fields = entry.get("fields")
        fields: list[Any] = raw_fields if isinstance(raw_fields, list) else []
        changed = ", ".join(str(field) for field in fields)
        timestamp = str(entry.get("timestamp") or "unknown")
        lines.append(f"**{timestamp}** — {author} updated: {changed}")
        raw_dropped = entry.get("dropped_fields")
        if isinstance(raw_dropped, list) and raw_dropped:
            dropped = ", ".join(str(field) for field in raw_dropped)
            lines.append(f"  Dropped as superseded: {dropped}")
        for key, label in (
            ("previous_severity", "severity"),
            ("previous_cvss", "CVSS"),
            ("previous_confidence", "confidence"),
        ):
            if entry.get(key) is not None:
                lines.append(f"  Previous {label}: {entry[key]}")
        if entry.get("reason"):
            lines.append(f"  Reason: {md_inline(entry['reason'])}")
        lines.append("")
    return lines
