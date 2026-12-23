"""Read-only inspection commands: ``strix targets`` and ``strix runs``.

Both commands answer a question about a scan without starting one: what would a
target resolve to, and what scans already exist under ``./strix_runs``. They need
no Docker, LLM, telemetry, or sandbox, so they are safe to run in scripts and
CI preflight checks.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import TYPE_CHECKING, Any

from rich.console import Console

from strix.core.paths import RUNS_DIR_NAME
from strix.interface.terminal_text import sanitize_terminal_text
from strix.report.runs import RunSummary, list_run_summaries


if TYPE_CHECKING:
    from collections.abc import Sequence


_DEFAULT_RUN_LIMIT = 20

# Which ``details`` field holds the resolved value for each target type.
_TARGET_VALUE_KEYS = {
    "repository": "target_repo",
    "local_code": "target_path",
    "web_application": "target_url",
    "ip_address": "target_ip",
    "api_spec": "target_spec",
}


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be an integer greater than 0")
    return parsed


def _target_row(target: dict[str, Any]) -> dict[str, Any]:
    """A JSON-safe summary of one resolved target from ``build_targets_info``."""
    target_type = str(target.get("type") or "unknown")
    raw_details = target.get("details")
    details: dict[str, Any] = raw_details if isinstance(raw_details, dict) else {}
    original = str(target.get("original") or "")
    key = _TARGET_VALUE_KEYS.get(target_type)
    value = details.get(key) if key else None
    row: dict[str, Any] = {
        "type": target_type,
        "original": original,
        "value": str(value or original),
    }
    workspace_subdir = details.get("workspace_subdir")
    if isinstance(workspace_subdir, str) and workspace_subdir:
        row["workspace_subdir"] = workspace_subdir
    if target_type == "api_spec":
        spec_format = details.get("spec_format")
        if spec_format:
            row["spec_format"] = str(spec_format)
        spec_title = details.get("spec_title")
        if spec_title:
            row["spec_title"] = str(spec_title)
        base_urls = details.get("base_urls")
        row["base_urls"] = [str(url) for url in base_urls] if isinstance(base_urls, list) else []
    return row


def _target_extras(row: dict[str, Any]) -> list[str]:
    extras: list[str] = []
    workspace_subdir = row.get("workspace_subdir")
    if workspace_subdir:
        extras.append(f"workspace subdir: {workspace_subdir}")
    if row["type"] == "api_spec":
        spec_format = row.get("spec_format") or "api"
        spec_title = row.get("spec_title")
        extras.append(
            f"spec: {spec_title} ({spec_format})" if spec_title else f"spec format: {spec_format}"
        )
        base_urls = row.get("base_urls") or []
        extras.append("base URLs: " + (", ".join(base_urls) if base_urls else "none declared"))
    return extras


def _print_targets(console: Console, rows: list[dict[str, Any]]) -> None:
    console.print(f"Resolved {len(rows)} target(s):", markup=False, highlight=False)
    for index, row in enumerate(rows, 1):
        line = f"  {index}. [{row['type']}] {row['original']}"
        if row["value"] and row["value"] != row["original"]:
            line += f" -> {row['value']}"
        extras = _target_extras(row)
        if extras:
            line += "\n     " + "; ".join(extras)
        console.print(sanitize_terminal_text(line), markup=False, highlight=False, soft_wrap=True)


def run_targets(argv: Sequence[str] | None = None) -> int:
    """``strix targets``: resolve and validate targets without starting a scan."""
    parser = argparse.ArgumentParser(
        prog="strix targets",
        description=(
            "Resolve and validate scan targets the way a scan would, then exit. "
            "No Docker, LLM, or sandbox is needed."
        ),
    )
    parser.add_argument(
        "-t",
        "--target",
        action="append",
        default=[],
        help="Target to resolve (URL, repository, local directory, API spec, domain, or IP). "
        "Repeatable.",
    )
    parser.add_argument(
        "--target-list",
        action="append",
        default=[],
        metavar="PATH",
        help="File with one target per non-empty, non-comment line. Repeatable.",
    )
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    args = parser.parse_args(argv)

    if not args.target and not args.target_list:
        parser.error("at least one --target or --target-list is required")

    # Imported lazily so ``strix runs`` never pays for the scan-setup import graph.
    from strix.interface.scan_setup import build_targets_info  # noqa: PLC0415

    namespace = argparse.Namespace(
        target=args.target or None,
        target_list=args.target_list or None,
    )
    try:
        build_targets_info(namespace)
    except ValueError as exc:
        sys.stderr.write(f"error: {sanitize_terminal_text(exc)}\n")
        return 2

    rows = [_target_row(target) for target in namespace.targets_info]
    if args.json:
        payload = {"count": len(rows), "targets": rows}
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        _print_targets(Console(), rows)
    return 0


def _run_row(run: RunSummary) -> dict[str, Any]:
    return {
        "run_name": run.run_name,
        "status": run.status,
        "target": run.target,
        "title": run.title,
        "findings": run.findings,
        "cost_usd": run.cost_usd,
        "started_at": run.started_at,
        "ended_at": run.ended_at,
        "resumable": run.resumable,
    }


def _print_runs(console: Console, runs: list[RunSummary]) -> None:
    headers = ("RUN", "STATUS", "FINDINGS", "COST", "TARGET")
    rows = [
        (
            run.run_name,
            run.status or "unknown",
            str(run.findings),
            f"${run.cost_usd:.2f}",
            run.target,
        )
        for run in runs
    ]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    last = len(headers) - 1

    def _format(values: tuple[str, ...]) -> str:
        cells = [value.ljust(widths[i]) if i < last else value for i, value in enumerate(values)]
        return "  ".join(cells).rstrip()

    console.print(
        sanitize_terminal_text(_format(headers)), markup=False, highlight=False, soft_wrap=True
    )
    for row in rows:
        console.print(
            sanitize_terminal_text(_format(row)), markup=False, highlight=False, soft_wrap=True
        )


def run_runs(argv: Sequence[str] | None = None) -> int:
    """``strix runs``: list prior scans under ``./strix_runs``, newest first."""
    parser = argparse.ArgumentParser(
        prog="strix runs",
        description=(
            f"List scans under ./{RUNS_DIR_NAME}, newest activity first. "
            "Reads run.json and vulnerabilities.json only; no scan is started."
        ),
    )
    parser.add_argument(
        "--limit",
        type=_positive_int,
        default=_DEFAULT_RUN_LIMIT,
        metavar="N",
        help="Show at most N runs (default: %(default)s).",
    )
    parser.add_argument("--all", action="store_true", help="Show every run, ignoring --limit.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    args = parser.parse_args(argv)

    runs = list_run_summaries()
    shown = runs if args.all else runs[: args.limit]
    if args.json:
        payload = {
            "count": len(shown),
            "total": len(runs),
            "runs": [_run_row(run) for run in shown],
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        return 0

    console = Console()
    if not shown:
        console.print(f"No runs found under ./{RUNS_DIR_NAME}.", markup=False, highlight=False)
        return 0
    _print_runs(console, shown)
    if len(shown) < len(runs):
        console.print(
            f"Showing {len(shown)} of {len(runs)} runs (use --all or --limit N for more).",
            markup=False,
            highlight=False,
        )
    return 0
