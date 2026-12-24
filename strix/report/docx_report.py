"""Fill a user's own Word template with a run's results (``strix report --format docx``).

Deterministic: the template is a ``.docx`` with Jinja tags (docxtpl), the
context is plain JSON built from the run's files, and no model is involved.
The context is the contract: a later, model-assisted stage can read the same
JSON. See ``docs/usage/docx-templates.mdx`` for the field reference.

Templates may come from other people, so rendering is sandboxed, macro
documents and oversized or zip-bomb files are rejected, and every value is
stripped of characters XML cannot hold and capped in length.
"""

from __future__ import annotations

import contextlib
import os
import re
import tempfile
import zipfile
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from typing import TYPE_CHECKING, Any

from markdown_it import MarkdownIt

from strix.amberowl_version import installed_version
from strix.core.report_language import report_language_code
from strix.core.retest import CHECK_STATUS_LABELS, as_list, as_mapping, reported_checks
from strix.report.compliance import map_finding, owasp_label
from strix.report.cvss4 import format_cvss4
from strix.report.cvss_rating import breakdown_vector, rationale_rows
from strix.report.html_report import SCAN_NOTE
from strix.report.run_data import RunData, load_run
from strix.report.writer import parse_fenced_code


if TYPE_CHECKING:
    from collections.abc import Mapping

    from jinja2 import Undefined
    from markdown_it.token import Token

SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

# Words Strix itself puts into a report, in the languages it ships labels for.
# Any other report language gets the English labels; a template can still
# branch on ``scan.report_language_code`` for its own wording.
LABELS: dict[str, dict[str, Any]] = {
    "en": {
        "severity": {
            "critical": "Critical",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
            "info": "Info",
        },
        "chain_demonstrated": "Demonstrated end to end",
        "chain_not_demonstrated": (
            "Not demonstrated end to end: each link is a filed finding, but the combined "
            "path was not run. Rated no higher than its strongest finding."
        ),
        "chain_escalates": "Rated higher than any single finding in it.",
    },
    "de": {
        "severity": {
            "critical": "Kritisch",
            "high": "Hoch",
            "medium": "Mittel",
            "low": "Niedrig",
            "info": "Info",
        },
        "chain_demonstrated": "Durchgängig nachgewiesen",
        "chain_not_demonstrated": (
            "Nicht durchgängig nachgewiesen: Jedes Glied ist ein gemeldeter Befund, der "
            "kombinierte Angriffsweg wurde aber nicht ausgeführt. Nicht höher bewertet als "
            "sein schwerster Befund."
        ),
        "chain_escalates": "Höher bewertet als jeder einzelne enthaltene Befund.",
    },
}


def labels_for(language_code: str) -> dict[str, Any]:
    """Strix's own report words for ``language_code`` (English when not shipped)."""
    return LABELS.get(language_code, LABELS["en"])


MAX_TEMPLATE_BYTES = 10 * 1024 * 1024
MAX_UNPACKED_BYTES = 100 * 1024 * 1024
MAX_ZIP_MEMBERS = 2000
MAX_COMPRESSION_RATIO = 200
MAX_FIELD_CHARS = 20_000
TRUNCATED_MARKER = " [truncated]"

# XML 1.0 cannot hold C0 controls (except tab and newline), lone surrogates or
# U+FFFE/U+FFFF; lxml refuses them, so they are removed. Carriage returns go too.
_XML_INVALID = re.compile("[\x00-\x08\x0b-\x1f\ud800-\udfff￾￿]")


class DocxTemplateError(RuntimeError):
    """The template cannot be used, or rendering it failed."""


def clean_text(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """``value`` as text Word can hold: invalid XML characters removed, length capped."""
    text = _XML_INVALID.sub("", "" if value is None else str(value))
    if len(text) > limit:
        text = text[: limit - len(TRUNCATED_MARKER)] + TRUNCATED_MARKER
    return text


def _inline_text(token: Token) -> str:
    parts: list[str] = []
    for child in token.children or []:
        if child.type in {"text", "code_inline", "html_inline"}:
            parts.append(child.content)
        elif child.type == "softbreak":
            parts.append(" ")
        elif child.type == "hardbreak":
            parts.append("\n")
    return "".join(parts)


def markdown_paragraphs(markdown: str) -> list[str]:
    """Markdown as plain paragraphs: markup dropped, list items bulleted, code kept verbatim.

    A table row becomes one paragraph with its cells joined by " · ", so a row
    stays readable as a row instead of falling apart into one paragraph per cell.
    """
    tokens = MarkdownIt("commonmark", {"html": False}).enable("table").parse(markdown or "")
    paragraphs: list[str] = []
    list_depth = 0
    row: list[str] | None = None
    for token in tokens:
        if token.type in {"bullet_list_open", "ordered_list_open"}:
            list_depth += 1
        elif token.type in {"bullet_list_close", "ordered_list_close"}:
            list_depth -= 1
        elif token.type == "tr_open":
            row = []
        elif token.type == "tr_close" and row is not None:
            if cells := [cell for cell in row if cell]:
                paragraphs.append(" · ".join(cells))
            row = None
        elif token.type == "inline":
            text = _inline_text(token).strip()
            if row is not None:
                row.append(text)
            elif text:
                paragraphs.append(f"• {text}" if list_depth else text)
        elif token.type in {"fence", "code_block"}:
            code = token.content.rstrip("\n")
            if code:
                paragraphs.append(code)
    return [clean_text(paragraph) for paragraph in paragraphs]


def _text_field(value: Any) -> tuple[str, list[str]]:
    paragraphs = markdown_paragraphs(str(value or ""))
    return clean_text("\n\n".join(paragraphs)), paragraphs


def _severity(value: Any) -> str:
    severity = str(value or "").strip().lower()
    return severity if severity in SEVERITIES else "info"


def _location_label(location: dict[str, Any]) -> str:
    where = " ".join(str(location[k]) for k in ("method", "endpoint") if location.get(k))
    return clean_text(where or location.get("target") or "unspecified location", 2000)


def _code_files(location: dict[str, Any]) -> list[str]:
    files: list[str] = []
    for raw in as_list(location.get("code_locations")):
        loc = as_mapping(raw) or {}
        if loc.get("file"):
            line = loc.get("start_line")
            files.append(clean_text(f"{loc['file']}:{line}" if line else loc["file"], 2000))
    return files


def _affected_locations(report: dict[str, Any]) -> list[dict[str, Any]]:
    """The original location first, then every location merged into the finding."""
    locations: list[dict[str, Any]] = [
        {
            "index": 1,
            "label": _location_label(report),
            "title": clean_text(report.get("title"), 2000),
            "files": _code_files(report),
            "evidence": "",
            "original": True,
        }
    ]
    for raw in as_list(report.get("affected_locations")):
        location = as_mapping(raw)
        if location is None:
            continue
        locations.append(
            {
                "index": len(locations) + 1,
                "label": _location_label(location),
                "title": clean_text(location.get("title"), 2000),
                "files": _code_files(location),
                "evidence": clean_text(location.get("evidence")),
                "original": False,
            }
        )
    return locations


def _finding_context(
    number: int, report: dict[str, Any], labels: dict[str, Any] | None = None
) -> dict[str, Any]:
    labels = labels or LABELS["en"]
    severity = _severity(report.get("severity"))
    language, code = parse_fenced_code(str(report.get("poc_script_code") or ""))
    locations = _affected_locations(report)
    finding: dict[str, Any] = {
        "number": number,
        "id": clean_text(report.get("id"), 200),
        "title": clean_text(report.get("title") or "Untitled finding", 2000),
        "severity": severity,
        "severity_upper": severity.upper(),
        "severity_label": labels["severity"][severity],
        "cvss_score": clean_text(report.get("cvss"), 50),
        "cvss4": clean_text(format_cvss4(report.get("cvss4")), 500),
        "cvss_version": clean_text(report.get("cvss_version"), 10),
        "cvss_vector": clean_text(report.get("cvss_vector"), 300),
        "cvss31_vector": clean_text(breakdown_vector(report.get("cvss_breakdown")), 300),
        "cvss_rationale": [
            {key: clean_text(value, 500) for key, value in row.items()}
            for row in rationale_rows(report)
        ],
        "cve": clean_text(report.get("cve"), 200),
        "cwe": clean_text(report.get("cwe"), 200),
        "owasp": clean_text(owasp_label(map_finding(report)["owasp_top10_2021"]), 500),
        "target": clean_text(report.get("target"), 2000),
        "endpoint": clean_text(report.get("endpoint"), 2000),
        "method": clean_text(report.get("method"), 20),
        "confidence": clean_text(str(report.get("confidence") or "").title(), 50),
        "remediation_summary": clean_text(report.get("remediation_summary"), 500),
        "found_at": clean_text(report.get("timestamp"), 100),
        "poc_code": clean_text(code),
        "poc_language": clean_text(language, 50),
        "affected_locations": locations,
        "has_multiple_locations": len(locations) > 1,
    }
    for name, source in (
        ("description", "description"),
        ("impact", "impact"),
        ("evidence", "evidence"),
        ("technical_analysis", "technical_analysis"),
        ("poc_description", "poc_description"),
        ("remediation", "remediation_steps"),
        ("fix_verification", "fix_verification"),
    ):
        text, paragraphs = _text_field(report.get(source))
        finding[name] = text
        finding[f"{name}_paragraphs"] = paragraphs
    return finding


def _scan_sections(run: RunData) -> dict[str, Any]:
    """Executive summary and the other closing sections, as text and paragraphs."""
    results = as_mapping(run.record.get("scan_results")) or {}
    sections: dict[str, Any] = {}
    for name in ("executive_summary", "methodology", "technical_analysis", "recommendations"):
        source = results.get(name)
        if name == "executive_summary" and not source:
            source = run.executive_markdown
        text, paragraphs = _text_field(source)
        sections[name] = text
        sections[f"{name}_paragraphs"] = paragraphs
    return sections


def _compliance_context(document: dict[str, Any] | None) -> dict[str, Any] | None:
    if document is None:
        return None
    categories: list[dict[str, Any]] = []
    for code, raw in sorted((as_mapping(document.get("owasp_top10_2021")) or {}).items()):
        entry = as_mapping(raw) or {}
        ids = [clean_text(i, 200) for i in as_list(entry.get("finding_ids"))]
        categories.append(
            {
                "code": clean_text(code, 20),
                "title": clean_text(entry.get("title"), 500),
                "finding_ids": ids,
                "count": len(ids),
            }
        )
    return {
        "note": clean_text(document.get("note")),
        "owasp_categories": categories,
        "unmapped": [clean_text(i, 200) for i in as_list(document.get("unmapped"))],
    }


def _chain_status(chain: dict[str, Any], labels: dict[str, Any]) -> str:
    """The chain's demonstration status in words; empty for chains from older runs."""
    if chain.get("demonstrated") is True:
        return str(labels["chain_demonstrated"])
    if chain.get("demonstrated") is False:
        return str(labels["chain_not_demonstrated"])
    return ""


def _attack_chains_context(
    document: dict[str, Any] | None, labels: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    labels = labels or LABELS["en"]
    chains: list[dict[str, Any]] = []
    for raw in as_list((document or {}).get("chains")):
        chain = as_mapping(raw) or {}
        severity = _severity(chain.get("severity"))
        impact, impact_paragraphs = _text_field(chain.get("impact"))
        evidence, evidence_paragraphs = _text_field(chain.get("evidence"))
        chains.append(
            {
                "id": clean_text(chain.get("id"), 200),
                "title": clean_text(chain.get("title"), 2000),
                "severity": severity,
                "severity_upper": severity.upper(),
                "severity_label": labels["severity"][severity],
                # Older templates used ``narrative``; the chain's impact is its closest match.
                "narrative": clean_text(chain.get("narrative")) or impact,
                "steps": [clean_text(step, 2000) for step in as_list(chain.get("steps"))],
                "impact": impact,
                "impact_paragraphs": impact_paragraphs,
                # None for chains recorded before the status existed.
                "demonstrated": chain.get("demonstrated")
                if isinstance(chain.get("demonstrated"), bool)
                else None,
                "status_label": _chain_status(chain, labels),
                "evidence": evidence,
                "evidence_paragraphs": evidence_paragraphs,
                "escalates": bool(chain.get("escalates")),
                "escalates_label": str(labels["chain_escalates"]) if chain.get("escalates") else "",
                "findings": [
                    {
                        "id": clean_text(link.get("id"), 200),
                        "title": clean_text(link.get("title"), 2000),
                        "severity": _severity(link.get("severity")),
                        "severity_label": labels["severity"][_severity(link.get("severity"))],
                        "missing": bool(link.get("missing")),
                    }
                    for link in (as_mapping(item) or {} for item in as_list(chain.get("findings")))
                ],
            }
        )
    return chains


def _retest_context(document: dict[str, Any] | None) -> dict[str, Any] | None:
    if document is None:
        return None
    summary = as_mapping(document.get("summary")) or {}
    return {
        "source": clean_text(document.get("source"), 2000),
        "summary": {clean_text(k, 50): clean_text(v, 50) for k, v in summary.items()},
        "findings": [
            {
                "id": clean_text(item.get("id"), 200),
                "title": clean_text(item.get("title"), 2000),
                "severity": _severity(item.get("severity")),
                "status": clean_text(item.get("status"), 50),
                "evidence": clean_text(item.get("evidence")),
            }
            for item in (as_mapping(raw) or {} for raw in as_list(document.get("findings")))
        ],
        "checks": [
            {
                "check": clean_text(item.get("check"), 200),
                "item": clean_text(item.get("item"), 500),
                "status": CHECK_STATUS_LABELS.get(str(item.get("status")), ""),
            }
            for item in reported_checks(document)
        ],
    }


def _strix_version() -> str:
    try:
        return installed_version()
    except PackageNotFoundError:
        return ""


def build_template_context(
    run: RunData, *, generated_at: str | None = None, notes: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """The values a template can use. Plain JSON types only, so it stays serialisable.

    ``notes`` as in :func:`strix.report.html_report.render_html_report`.
    """
    notes = notes or {}
    record = run.record
    language_code = report_language_code(
        str(record.get("report_language")) if record.get("report_language") else None
    )
    labels = labels_for(language_code)
    ordered = sorted(
        run.vulnerabilities,
        key=lambda r: (SEVERITIES.index(_severity(r.get("severity"))), str(r.get("id") or "")),
    )
    findings = [
        _finding_context(number, report, labels) for number, report in enumerate(ordered, 1)
    ]
    for finding, report in zip(findings, ordered, strict=True):
        finding["notes"], finding["notes_paragraphs"] = _text_field(
            notes.get(str(report.get("id")))
        )
    scan_notes, scan_notes_paragraphs = _text_field(notes.get(SCAN_NOTE))
    counts = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    targets = [
        clean_text((as_mapping(t) or {}).get("original"), 2000)
        for t in as_list(record.get("targets_info"))
    ]
    compliance = _compliance_context(run.compliance)
    chains = _attack_chains_context(run.attack_chains, labels)
    retest = _retest_context(run.retest)
    errors = [clean_text(f"{name}: {error}", 1000) for name, error in run.artifact_errors.items()]
    return {
        "scan": {
            "run_name": clean_text(record.get("run_name") or run.run_dir.name, 500),
            "status": clean_text(record.get("status") or "unknown", 50),
            "start_time": clean_text(record.get("start_time"), 100),
            "end_time": clean_text(record.get("end_time"), 100),
            "targets": [t for t in targets if t],
            "generated_at": generated_at or datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
            "strix_version": _strix_version(),
            "report_language": clean_text(record.get("report_language") or "English", 50),
            "report_language_code": language_code,
            "incomplete": bool(errors) or record.get("status") != "completed",
            "artifact_errors": errors,
        },
        "counts": {**counts, "total": len(findings)},
        "counts_list": [
            {"severity": s, "label": labels["severity"][s], "count": counts[s]} for s in SEVERITIES
        ],
        **_scan_sections(run),
        "notes": scan_notes,
        "notes_paragraphs": scan_notes_paragraphs,
        "findings": findings,
        "compliance": compliance,
        "attack_chains": chains,
        "retest": retest,
        "labels": labels,
        "has_findings": bool(findings),
        "has_compliance": compliance is not None,
        "has_attack_chains": bool(chains),
        "has_retest": retest is not None,
    }


def validate_template(path: Path) -> None:
    """Reject anything that is not a plain, reasonably sized ``.docx``."""
    if path.suffix.lower() != ".docx":
        raise DocxTemplateError(f"{path} is not a .docx file (macro documents are not accepted)")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise DocxTemplateError(f"template {path} cannot be read: {exc}") from exc
    if size > MAX_TEMPLATE_BYTES:
        raise DocxTemplateError(f"template {path} is larger than {MAX_TEMPLATE_BYTES >> 20} MB")
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            _check_members(path, members)
            # Read only after the size checks, and never more than 1 MB of it.
            content_types = b""
            if "[Content_Types].xml" in archive.namelist():
                with archive.open("[Content_Types].xml") as part:
                    content_types = part.read(1 << 20)
    except (zipfile.BadZipFile, OSError) as exc:
        raise DocxTemplateError(f"template {path} is not a valid Word document") from exc
    names = {member.filename for member in members}
    if any(name.lower().endswith("vbaproject.bin") for name in names) or (
        b"macroEnabled" in content_types
    ):
        raise DocxTemplateError(f"template {path} contains macros; save it as a plain .docx")


def _check_members(path: Path, members: list[zipfile.ZipInfo]) -> None:
    if "word/document.xml" not in {member.filename for member in members}:
        raise DocxTemplateError(f"template {path} is not a valid Word document")
    if len(members) > MAX_ZIP_MEMBERS:
        raise DocxTemplateError(f"template {path} has too many parts")
    unpacked = sum(member.file_size for member in members)
    if unpacked > MAX_UNPACKED_BYTES or any(
        member.compress_size and member.file_size / member.compress_size > MAX_COMPRESSION_RATIO
        for member in members
        if member.file_size > 1024 * 1024
    ):
        raise DocxTemplateError(f"template {path} unpacks to an unsafe size")


def _recording_undefined(missing: set[str], blocked: set[str]) -> type[Undefined]:
    """An Undefined that renders empty and remembers which field was missing.

    The sandbox answers an unsafe attribute (``__class__`` and the like) with
    an Undefined carrying ``SecurityError``; those are kept apart as blocked.
    """
    from jinja2 import ChainableUndefined
    from jinja2.exceptions import SecurityError

    class RecordingUndefined(ChainableUndefined):
        __slots__ = ()

        def _record(self) -> None:
            name = self._undefined_name
            if name:
                target = blocked if self._undefined_exception is SecurityError else missing
                target.add(str(name))

        def __str__(self) -> str:
            self._record()
            return ""

        def __iter__(self) -> Any:
            self._record()
            return iter(())

    return RecordingUndefined


def _template_error_message(exc: Exception) -> str:
    message = getattr(exc, "message", None) or str(exc)
    near = " ".join(" ".join(getattr(exc, "docx_context", []) or []).split())
    return f"{message} (near: {near[:200]})" if near else str(message)


def render_docx(
    template: Path, context: dict[str, Any], output: Path, *, strict: bool = False
) -> list[str]:
    """Render ``template`` with ``context`` into ``output``; returns warnings.

    Unknown fields render empty and come back as a warning (an error when
    ``strict``). Syntax errors and blocked operations raise
    :class:`DocxTemplateError`. ``output`` is written atomically.
    """
    from docxtpl import DocxTemplate
    from jinja2 import TemplateError
    from jinja2.sandbox import SandboxedEnvironment

    validate_template(template)
    if output.resolve() == template.resolve():
        raise DocxTemplateError("the output path is the template itself; choose another -o")

    missing: set[str] = set()
    blocked: set[str] = set()
    env = SandboxedEnvironment(undefined=_recording_undefined(missing, blocked))
    document: Any = DocxTemplate(str(template))  # docxtpl ships no type hints
    try:
        document.render(context, jinja_env=env, autoescape=True)
    except TemplateError as exc:
        raise DocxTemplateError(f"template error: {_template_error_message(exc)}") from exc
    # lxml's XMLSyntaxError is a SyntaxError; docxtpl/python-docx raise the others
    # for a document whose parts are broken.
    except (
        SyntaxError,
        KeyError,
        ValueError,
        zipfile.BadZipFile,
        # A template can divide by zero, exceed the sandbox's range cap, or recurse.
        ArithmeticError,
        TypeError,
        RecursionError,
        MemoryError,
    ) as exc:
        raise DocxTemplateError(f"template {template} could not be rendered: {exc}") from exc

    warnings: list[str] = []
    if blocked:
        warnings.append(
            f"template tried blocked attribute(s), left empty: {', '.join(sorted(blocked))}"
        )
    if missing:
        warnings.append(f"template references unknown field(s): {', '.join(sorted(missing))}")
    if strict and warnings:
        raise DocxTemplateError(warnings[0])

    output.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{output.name}.", suffix=".tmp", dir=output.parent)
    os.close(fd)
    try:
        document.save(tmp_name)
        Path(tmp_name).replace(output)
    except BaseException:
        with contextlib.suppress(OSError):
            Path(tmp_name).unlink()
        raise
    return warnings


def export_docx(
    run_dir: Path,
    template: Path,
    output: Path,
    *,
    strict: bool = False,
    notes: Mapping[str, str] | None = None,
) -> list[str]:
    """Load ``run_dir`` and render it into ``output`` through ``template``; returns warnings."""
    run = load_run(run_dir)
    context = build_template_context(run, notes=notes)
    warnings = render_docx(template, context, output, strict=strict)
    if run.artifact_errors:
        warnings.append(
            "the run recorded output files that could not be written: "
            + ", ".join(sorted(run.artifact_errors))
        )
    return warnings
