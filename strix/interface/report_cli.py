"""``strix report [RUN] --format html|pdf|docx``: export a run's report.

HTML is the self-contained ``report.html`` (also written at every save).
PDF reuses the viewer's branded report and, like the viewer, encrypts it
with AES-256 under a freshly generated password, because it carries full
proof-of-concept detail. ``--no-encrypt`` writes it in the clear.
DOCX fills the user's own Word template (``--template``); see
``strix.report.docx_report``. It is not encrypted.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from rich.console import Console

from strix.core.paths import latest_run_dir, run_dir_for, run_record_path
from strix.interface.branding import command
from strix.interface.viewer.report_pdf import encrypt_pdf, generate_password, generate_report_pdf
from strix.report.docx_report import DocxTemplateError, export_docx
from strix.report.html_report import HTML_REPORT_FILENAME, ReportDataError, render_html_report


def _resolve(run: str | None) -> Path | None:
    if run is None:
        return latest_run_dir()
    as_path = Path(run).expanduser()
    for candidate in (as_path, run_dir_for(run)):
        if run_record_path(candidate).is_file():
            return candidate.resolve()
    return None


def run_report(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog=f"{command()} report",
        description="Export the report of a scan run as HTML, PDF, or a filled Word template.",
    )
    parser.add_argument(
        "run",
        nargs="?",
        help="Run name under ./amberowl_runs or a run directory. Default: the latest run.",
    )
    parser.add_argument("--format", choices=["html", "pdf", "docx"], default="html")
    parser.add_argument("-o", "--output", help="Output file. Default: inside the run directory.")
    parser.add_argument(
        "--no-encrypt",
        action="store_true",
        help="PDF only: write it unencrypted. It contains full PoC detail.",
    )
    parser.add_argument(
        "--template",
        help="DOCX only: your Word template (.docx with {{ ... }} fields) to fill.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="DOCX only: fail when the template uses a field amberowl does not provide.",
    )
    args = parser.parse_args(argv)
    if args.format == "docx" and not args.template:
        parser.error("--format docx needs --template <file.docx>")
    out = Console(highlight=False)
    err = Console(stderr=True, highlight=False)

    run_dir = _resolve(args.run)
    if run_dir is None:
        target = f"'{args.run}'" if args.run else "any run under ./amberowl_runs"
        err.print(f"No run found: {target}.", markup=False)
        return 1

    try:
        return _export(args, run_dir, out)
    except (ReportDataError, DocxTemplateError, OSError) as exc:
        err.print(f"Could not write the report: {exc}", markup=False)
        return 1


def _export(args: argparse.Namespace, run_dir: Path, out: Console) -> int:
    if args.format == "docx":
        output = Path(args.output) if args.output else run_dir / f"report-{run_dir.name}.docx"
        warnings = export_docx(
            run_dir, Path(args.template).expanduser(), output, strict=args.strict
        )
        err = Console(stderr=True, highlight=False)
        for warning in warnings:
            err.print(f"Warning: {warning}", markup=False)
        out.print(f"DOCX report (unencrypted, contains full PoC detail): {output}", markup=False)
        return 0
    if args.format == "html":
        output = Path(args.output) if args.output else run_dir / HTML_REPORT_FILENAME
        output.write_text(render_html_report(run_dir), encoding="utf-8")
        out.print(f"HTML report: {output}", markup=False)
        return 0

    pdf = generate_report_pdf(run_dir)
    output = Path(args.output) if args.output else run_dir / f"report-{run_dir.name}.pdf"
    if args.no_encrypt:
        output.write_bytes(pdf)
        out.print(f"PDF report (unencrypted): {output}", markup=False)
        return 0
    password = generate_password()
    output.write_bytes(encrypt_pdf(pdf, password))
    out.print(f"PDF report (AES-256): {output}", markup=False)
    out.print(f"Password: {password}", markup=False)
    out.print("Store the password separately; it is not saved anywhere.")
    return 0
