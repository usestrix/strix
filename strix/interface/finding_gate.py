"""Severity threshold shared by local and cloud CLI gates."""

from typing import Any


FAIL_ON_SEVERITIES = ("critical", "high", "medium", "low", "info")


def findings_fail_build(reports: list[dict[str, Any]], fail_on: str | None) -> bool:
    """Block on findings at or above the threshold, or of unknown severity."""
    if not reports:
        return False
    if fail_on is None:
        return True
    threshold = FAIL_ON_SEVERITIES.index(fail_on)
    for report in reports:
        severity = str(report.get("severity") or "").strip().lower()
        if severity == "none":
            continue
        if severity not in FAIL_ON_SEVERITIES:
            return True
        if FAIL_ON_SEVERITIES.index(severity) <= threshold:
            return True
    return False
