"""Self-contained HTML report for a run directory.

One file, no scripts, no external requests: the executive report, a severity
overview, and every finding, rendered from the artifacts the scan already
wrote (``run.json``, ``vulnerabilities.json``, ``penetration_test_report.md``).

Finding text quotes the scanned target, so it is untrusted. Markdown is
rendered with raw HTML disabled (markdown-it escapes it), link targets go
through markdown-it's URL validation (no ``javascript:``), and a
Content-Security-Policy forbids scripts and remote loads even if something
slipped through.
"""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from markdown_it import MarkdownIt

from strix.core.paths import run_record_path
from strix.core.retest import as_list, as_mapping
from strix.report.writer import atomic_write_text, render_vulnerability_md


if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path


HTML_REPORT_FILENAME = "report.html"
SCAN_NOTE = "scan"
_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_COLORS = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#b45309",
    "low": "#1d4ed8",
    "info": "#4b5563",
}
_CSS = """
body{font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
color:#111827;max-width:960px;margin:0 auto;padding:32px 24px;background:#fff}
h1{font-size:28px;margin:0 0 4px}h2{border-bottom:1px solid #e5e7eb;padding-bottom:6px;
margin-top:40px}h3{margin-top:28px}.meta{color:#4b5563;margin:0 0 24px}
table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #e5e7eb;
padding:6px 10px;text-align:left;vertical-align:top}th{background:#f9fafb}
pre{background:#f3f4f6;padding:12px;overflow-x:auto;border-radius:6px}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace}
.grid{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}
.tile{flex:1;min-width:110px;border-radius:8px;padding:12px;color:#fff}
.tile b{display:block;font-size:26px}.badge{display:inline-block;color:#fff;
border-radius:4px;padding:1px 8px;font-size:12px;font-weight:600;text-transform:uppercase}
.finding{border:1px solid #e5e7eb;border-radius:8px;padding:4px 20px 12px;margin:20px 0}
nav ol{padding-left:20px}@media print{.finding{break-inside:avoid-page}}
"""
_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"


def _markdown() -> MarkdownIt:
    return MarkdownIt("commonmark", {"html": False, "linkify": False}).enable("table")


class ReportDataError(RuntimeError):
    """A run file exists but cannot be read, so a report would be wrong."""


def load_json(path: Path, default: Any) -> Any:
    """Parse ``path``; a missing file gives ``default``.

    An unreadable or corrupt file raises instead: rendering it as empty would
    show "No findings were recorded" for a run that has findings.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return default
    except OSError as exc:
        raise ReportDataError(f"{path} could not be read: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReportDataError(f"{path} is not valid JSON: {exc}") from exc


def _severity(value: Any) -> str:
    severity = str(value or "").strip().lower()
    return severity if severity in _SEVERITIES else "info"


def render_html_report(run_dir: Path, notes: Mapping[str, str] | None = None) -> str:
    """The full report for ``run_dir`` as one HTML document.

    ``notes`` are the operator's own, as Markdown: by finding id, or under
    ``SCAN_NOTE`` for the whole scan.
    """
    notes = notes or {}
    record = as_mapping(load_json(run_record_path(run_dir), {})) or {}
    vulns: list[dict[str, Any]] = [
        entry
        for entry in (
            as_mapping(raw) for raw in as_list(load_json(run_dir / "vulnerabilities.json", []))
        )
        if entry is not None
    ]
    try:
        executive = (run_dir / "penetration_test_report.md").read_text(encoding="utf-8")
    except OSError:
        executive = ""

    md = _markdown()
    esc = html.escape
    run_name = str(record.get("run_name") or run_dir.name)
    rules_day = (as_mapping(record.get("check_rules")) or {}).get("date")
    counts = dict.fromkeys(_SEVERITIES, 0)
    for vuln in vulns:
        counts[_severity(vuln.get("severity"))] += 1

    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>amberowl report: {esc(run_name)}</title>",
        f"<style>{_CSS}</style></head><body>",
        "<h1>Security Penetration Test Report</h1>",
        '<p class="meta">'
        + " &middot; ".join(
            esc(str(bit))
            for bit in (
                f"Run {run_name}",
                f"status {record.get('status') or 'unknown'}",
                f"started {record.get('start_time') or 'unknown'}",
                f"generated {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}",
                *([f"rules of the fixed checks from {rules_day}"] if rules_day else []),
            )
        )
        + "</p>",
        '<div class="grid">',
    ]
    parts.extend(
        f'<div class="tile" style="background:{_COLORS[name]}"><b>{counts[name]}</b>'
        f"{name.title()}</div>"
        for name in _SEVERITIES
    )
    parts.append("</div>")

    if vulns:
        parts.append("<nav><h2>Findings</h2><ol>")
        for vuln in vulns:
            vid = esc(str(vuln.get("id") or ""))
            severity = _severity(vuln.get("severity"))
            parts.append(
                f'<li><a href="#{vid}">{esc(str(vuln.get("title") or "Untitled"))}</a> '
                f'<span class="badge" style="background:{_COLORS[severity]}">{severity}</span>'
                "</li>"
            )
        parts.append("</ol></nav>")
    else:
        parts.append("<p>No findings were recorded for this run.</p>")

    if executive.strip():
        parts.append('<section id="summary">')
        parts.append(md.render(executive.replace("# Security Penetration Test Report", "", 1)))
        parts.append("</section>")

    if scan_note := notes.get(SCAN_NOTE):
        parts.append(f'<section id="notes"><h2>Notes</h2>{md.render(scan_note)}</section>')

    if vulns:
        parts.append("<h2>Finding Details</h2>")
        for vuln in vulns:
            vid = esc(str(vuln.get("id") or ""))
            parts.append(f'<section class="finding" id="{vid}">')
            parts.append(md.render(render_vulnerability_md(vuln)))
            if note := notes.get(str(vuln.get("id"))):
                parts.append(f"<h2>Notes</h2>{md.render(note)}")
            parts.append("</section>")

    parts.append("</body></html>")
    return "\n".join(parts) + "\n"


def write_html_report(run_dir: Path) -> Path:
    path = run_dir / HTML_REPORT_FILENAME
    atomic_write_text(path, render_html_report(run_dir))
    return path
