"""The scans of the current folder, as the page lists them."""

from __future__ import annotations

from typing import Any

from strix.core.paths import current_folder
from strix.report.runs import list_run_summaries


MAX_RUNS = 500


def list_runs(current: str) -> dict[str, Any]:
    """Newest first. ``current`` is the scan this process runs, if there is one."""
    folder = current_folder()
    runs = list_run_summaries() if folder else []
    return {
        "folder": folder,
        "total": len(runs),
        "runs": [
            {
                "name": run.run_name,
                "target": run.target[:300],
                "title": run.title[:300],
                "started_at": run.started_at,
                "status": run.status,
                "findings": run.findings,
                "current": run.run_name == current,
            }
            for run in runs[:MAX_RUNS]
        ],
    }
