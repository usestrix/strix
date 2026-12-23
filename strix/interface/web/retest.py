"""Results of a re-test as the page shows them: one row per finding of the earlier run."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from strix.core.retest import as_list, as_mapping, build_retest_document
from strix.interface.web.leads import without_secrets
from strix.tools.retest.tools import get_retest_results


if TYPE_CHECKING:
    from strix.report.state import ReportState

PLACE_FIELDS = ("method", "endpoint", "target")
RESULT_FIELDS = ("title", "severity", "status", "evidence", "new_report_id", "recorded_at")

CHECK_FIELDS = ("asset", "check", "item", "status", "reason", "proven")


def retest_source(state: ReportState | None) -> dict[str, Any] | None:
    """What this run re-tests, or None when it is no re-test."""
    return as_mapping((state.scan_config or {}).get("retest")) if state is not None else None


def check_rows(document: dict[str, Any]) -> list[dict[str, Any]]:
    """The fixed checks compared with the earlier run, as rows of the same list."""
    checks = as_mapping(document.get("checks")) or {}
    items = [row for raw in as_list(checks.get("items")) if (row := as_mapping(raw)) is not None]
    return [
        {
            "id": f"check-{number}",
            "kind": "check",
            **without_secrets({name: str(row.get(name) or "") for name in CHECK_FIELDS}),
        }
        for number, row in enumerate(items, 1)
    ]


def retest_rows(state: ReportState | None) -> list[dict[str, Any]]:
    """The rows of ``retest.json`` so far, with the place of each earlier finding."""
    source = retest_source(state)
    if state is None or source is None:
        return []
    document = build_retest_document(source, get_retest_results(), state.retest_checks)
    if document is None:
        return []
    earlier = {
        str(finding.get("id")): finding
        for finding in map(as_mapping, as_list(source.get("findings")))
        if finding is not None
    }
    rows = [
        {
            "id": row["id"],
            **without_secrets(
                {name: str(row.get(name) or "") for name in RESULT_FIELDS}
                | {name: str(earlier[row["id"]].get(name) or "") for name in PLACE_FIELDS}
            ),
        }
        for row in document["findings"]
    ]
    return [*rows, *check_rows(document)]
