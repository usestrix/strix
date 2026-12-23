"""Build a report for download, from the files the scan has written so far."""

from __future__ import annotations

import asyncio
import re
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.core.found_secrets import redact_for_report
from strix.interface.web.folders import remember_template
from strix.report.docx_report import DocxTemplateError, build_template_context, render_docx
from strix.report.html_report import SCAN_NOTE, ReportDataError, render_html_report
from strix.report.run_data import load_run


if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from strix.interface.web.review import Review
    from strix.report.run_data import RunData
    from strix.report.state import ReportState

FORMATS = ("html", "pdf", "docx")
KEEP_SECONDS = 300.0


@dataclass(frozen=True)
class Report:
    ticket: str
    name: str
    content: bytes


class ReportExport:
    """Keeps the latest export in memory for a few minutes; nothing is left on disk."""

    def __init__(self, report_state: Callable[[], ReportState | None], review: Review) -> None:
        self._report_state = report_state
        self._review = review
        self._report: Report | None = None
        self._busy = False

    def find(self, ticket: str) -> Report | None:
        report = self._report
        if report is None or not secrets.compare_digest(ticket.encode(), report.ticket.encode()):
            return None
        return report

    async def build(self, payload: dict[str, Any]) -> dict[str, Any]:
        state = self._report_state()
        if state is None:
            raise ValueError("The scan has not started yet")
        kind = payload.get("format")
        if kind not in FORMATS:
            raise ValueError(f"The format must be one of: {', '.join(FORMATS)}")
        template = payload.get("template")
        if kind == "docx" and (not isinstance(template, str) or not template.strip()):
            raise ValueError("Choose your Word template first")
        notes: dict[str, str] = {}
        if payload.get("include_notes") is True:
            notes = {
                key: redact_for_report(text) for key, text in self._review.for_report().items()
            }
            if self._review.problem:
                raise RuntimeError(self._review.problem)
            _keep_orphans(notes, {str(report.get("id")) for report in state.vulnerability_reports})
        encrypt = kind == "pdf" and payload.get("encrypt") is not False
        password = secrets.token_urlsafe(16) if encrypt else ""
        if self._busy:
            raise RuntimeError("Another report is being built. Try again in a moment")
        run_dir = state.get_run_dir()
        self._busy = True
        building = asyncio.get_running_loop().run_in_executor(
            None, _render, run_dir, kind, notes, str(template or "").strip(), password
        )
        building.add_done_callback(self._built)
        try:
            # A closed tab cannot stop the thread, so it stays busy until that is done.
            content, warnings, missing = await asyncio.shield(building)
        except (ReportDataError, DocxTemplateError) as exc:
            raise ValueError(str(exc)) from exc
        name = re.sub(r"[^A-Za-z0-9._-]+", "-", f"report-{run_dir.name}")[:120]
        report = Report(secrets.token_urlsafe(32), f"{name}.{kind}", content)
        self._report = report
        asyncio.get_running_loop().call_later(KEEP_SECONDS, self._forget, report)
        return {
            "url": f"/report/{report.ticket}",
            "name": report.name,
            "password": password,
            # A finding that never reached the disk is missing from the report too.
            "incomplete": sorted({*state.artifact_errors, *missing}),
            "warnings": warnings,
        }

    def _built(self, building: asyncio.Future[tuple[bytes, list[str], list[str]]]) -> None:
        self._busy = False
        if not building.cancelled():
            building.exception()  # marks it as seen when the tab is gone

    def _forget(self, report: Report) -> None:
        if self._report is report:
            self._report = None


def _keep_orphans(notes: dict[str, str], findings: set[str]) -> None:
    """Move notes on findings an agent has withdrawn since to the notes on the scan."""
    orphans = sorted(notes.keys() - findings - {SCAN_NOTE})
    parts = [notes.pop(SCAN_NOTE, "")]
    parts += [f"**{item_id} (no longer a finding)**\n\n{notes.pop(item_id)}" for item_id in orphans]
    if text := "\n\n".join(part for part in parts if part):
        notes[SCAN_NOTE] = text


def _render(
    run_dir: Path, kind: str, notes: Mapping[str, str], template: str, password: str
) -> tuple[bytes, list[str], list[str]]:
    """The file, warnings about the template, and the files the scan could not write."""
    # The renderers show an unreadable file as an empty one; this raises instead.
    run = load_run(run_dir)
    content, warnings = _content(run, run_dir, kind, notes, template, password)
    return content, warnings, list(run.artifact_errors)


def _content(
    run: RunData,
    run_dir: Path,
    kind: str,
    notes: Mapping[str, str],
    template: str,
    password: str,
) -> tuple[bytes, list[str]]:
    if kind == "html":
        return render_html_report(run_dir, notes).encode("utf-8"), []
    if kind == "pdf":
        # reportlab is slow to import and most scans never export a PDF.
        from strix.interface.viewer.report_pdf import (  # noqa: PLC0415
            encrypt_pdf,
            generate_report_pdf,
        )

        pdf = generate_report_pdf(run_dir, notes)
        return encrypt_pdf(pdf, password) if password else pdf, []
    with tempfile.TemporaryDirectory(prefix="amberowl-report-") as folder:
        source = Path(template).expanduser()
        if not source.is_file():
            raise DocxTemplateError(f"There is no file {source}")
        output = Path(folder) / "report.docx"
        warnings = render_docx(source, build_template_context(run, notes=notes), output)
        remember_template(source)
        return output.read_bytes(), warnings
