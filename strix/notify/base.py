"""Notification event, severity filter and the notifier protocol."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, Protocol


if TYPE_CHECKING:
    from collections.abc import Mapping


SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def severity_rank(severity: str) -> int:
    """Index in ``SEVERITY_ORDER``; unknown severities rank below ``info``."""
    name = severity.strip().lower()
    return SEVERITY_ORDER.index(name) if name in SEVERITY_ORDER else len(SEVERITY_ORDER)


def meets_min_severity(severity: str, min_severity: str) -> bool:
    return severity_rank(severity) <= severity_rank(min_severity)


@dataclass(frozen=True)
class NotificationEvent:
    kind: Literal["vulnerability_filed", "scan_finished"]
    run_name: str | None = None
    title: str | None = None
    severity: str | None = None
    cvss: float | None = None
    target: str | None = None
    url: str | None = None
    summary: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class Notifier(Protocol):
    def accepts(self, event: NotificationEvent) -> bool: ...

    async def send(self, event: NotificationEvent) -> None: ...


def _one_line(value: Any, limit: int = 240) -> str | None:
    if not isinstance(value, str):
        return None
    flat = " ".join(value.split())
    return flat[:limit] or None


def build_vulnerability_event(
    report: Mapping[str, Any],
    *,
    run_name: str | None = None,
    url: str | None = None,
) -> NotificationEvent:
    """Event for a filed finding. Keys it does not know are ignored."""
    cvss = report.get("cvss")
    return NotificationEvent(
        kind="vulnerability_filed",
        run_name=run_name,
        title=_one_line(report.get("title")),
        severity=_one_line(report.get("severity")),
        cvss=float(cvss) if isinstance(cvss, int | float) else None,
        target=_one_line(report.get("target") or report.get("endpoint")),
        url=url,
        summary=_one_line(report.get("impact") or report.get("description")),
    )


def build_scan_finished_event(
    *,
    run_name: str | None,
    counts: Mapping[str, int],
    url: str | None = None,
) -> NotificationEvent:
    """Event for the end of a scan; its severity is the worst finding filed."""
    worst = next((name for name in SEVERITY_ORDER if counts.get(name)), None)
    parts = ", ".join(f"{counts[name]} {name}" for name in SEVERITY_ORDER if counts.get(name))
    return NotificationEvent(
        kind="scan_finished",
        run_name=run_name,
        title="Scan finished",
        severity=worst,
        url=url,
        summary=f"{sum(counts.values())} finding(s)" + (f": {parts}" if parts else ""),
    )
