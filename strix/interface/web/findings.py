"""Findings as the page shows them: the report's own wording for the derived facts."""

from __future__ import annotations

import logging
from typing import Any

from strix.report.cvss_rating import rationale_rows
from strix.report.machine_evidence import describe_item, verified_items
from strix.report.writer import (
    finding_facts,
    render_affected_locations,
    render_update_history,
)


logger = logging.getLogger(__name__)


def with_details(finding: dict[str, Any]) -> dict[str, Any]:
    """``finding`` plus the facts, CVSS reasons and checked evidence the reports derive."""
    try:
        return {
            **finding,
            "facts": finding_facts(finding),
            "cvss_reasons": rationale_rows(finding),
            "checked": [describe_item(item) for item in verified_items(finding)],
            "more": "\n".join(
                [
                    *render_affected_locations(finding),
                    *render_update_history(finding.get("update_history")),
                ]
            ),
        }
    except Exception:
        # Raising here would cut off every tab for as long as this finding exists.
        logger.exception("could not derive the details of finding %s", finding.get("id"))
        return {**finding, "details_missing": True}
