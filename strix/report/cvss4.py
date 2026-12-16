"""CVSS 4.0 scoring for vulnerability reports.

A report's 4.0 vector is scored here and stored as
``report["cvss4"] = {"vector", "score", "severity"}``. In a 4.0 scan (the
default) it is the finding's rating; in a 3.1 scan it is shown beside the
3.1 rating. See :mod:`strix.report.cvss_rating`.
"""

from __future__ import annotations

from typing import Any

from cvss import CVSS4
from cvss.exceptions import CVSS4Error


CVSS4_PREFIX = "CVSS:4.0/"
_MAX_VECTOR_CHARS = 300


def score_cvss4(vector: str) -> tuple[dict[str, Any] | None, str | None]:
    """Score a CVSS 4.0 vector, or return the error to show the agent."""
    vector = vector.strip()
    if not vector.startswith(CVSS4_PREFIX) or len(vector) > _MAX_VECTOR_CHARS:
        return None, (
            "cvss4_vector must be a CVSS 4.0 vector starting with 'CVSS:4.0/', e.g. "
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
        )
    try:
        parsed = CVSS4(vector)
    except CVSS4Error as exc:
        return None, f"Invalid cvss4_vector: {exc}"
    severity = str(parsed.severity).lower()
    if parsed.base_score is None:
        return None, f"Invalid cvss4_vector: no base score for {vector}"
    return {
        "vector": parsed.clean_vector(),
        "score": float(parsed.base_score),
        "severity": "info" if severity == "none" else severity,
    }, None


def format_cvss4(value: Any) -> str:
    """``9.3 (Critical) CVSS:4.0/...`` for report text, or "" when absent."""
    if not isinstance(value, dict):
        return ""
    data: dict[str, Any] = value  # pyright: ignore[reportUnknownVariableType]
    vector = data.get("vector")
    score = data.get("score")
    if not isinstance(vector, str) or not isinstance(score, int | float):
        return ""
    severity = str(data.get("severity") or "").title()
    return f"{score:.1f} ({severity}) {vector}" if severity else f"{score:.1f} {vector}"
