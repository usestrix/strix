"""What the window shows, worked out from what the scan sent. Same wording as the web page."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.app.link import card_key
from strix.app.wording import wording_for


if TYPE_CHECKING:
    from collections.abc import Collection

    from strix.app.link import Link

_CONNECTION = {
    "connecting": "Connecting…",
    "retrying": "Connection lost, trying again…",
    "stopping": "Stopping the scan…",
    "closing": "Closing the scan. The start page opens in a moment…",
    "ended": "Scan ended.",
    "refused": "Not connected",
}
SEVERITIES = ("critical", "high", "medium", "low", "info")
_INVISIBLE = re.compile(
    "[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]"
)


def plain(text: object, limit: int) -> str:
    """Names and reasons are written by a model: keep them apart from the wording of the window."""
    clean = _INVISIBLE.sub(" ", str(text or ""))
    return f"{clean[:limit]}…" if len(clean) > limit else clean


def status(link: Link) -> str:
    if waiting := _CONNECTION.get(link.connection):
        return waiting
    state = link.state
    if state is None:
        return "Connecting…"
    if count := state["pending_approval_count"]:
        return f"{count} waiting for you"
    if state.get("sign_in"):
        return "Paused, sign in again"
    if state.get("setup"):
        return "Set up your scan"
    return f"Scan {state['scan_state']}"


def is_over(link: Link) -> bool:
    """Whether nothing gets lost when the window closes."""
    return link.state is not None and link.state["scan_state"] not in ("running", "setup")


def mood(link: Link) -> str:
    state = link.state
    if link.connection == "open" and state is not None:
        if state["pending_approval_count"] or state.get("sign_in"):
            return "alert"
        return "asleep" if is_over(link) else "watching"
    return "watching" if link.connection == "connecting" else "asleep"


def facts(link: Link) -> list[dict[str, str]]:
    state = link.state
    if state is None or state.get("setup"):
        return []
    targets = ", ".join(state["targets"])
    if more := state["target_count"] - len(state["targets"]):
        targets += f" and {more} more"
    usage: dict[str, Any] = state.get("usage") or {}
    cost = usage.get("cost")
    shown = "Subscription" if state.get("subscription") else ""
    if not shown and isinstance(cost, int | float):
        shown = f"${cost:.2f}"
    rows = (
        ("Scan", state.get("run")),
        ("Target", targets),
        ("Model", state.get("model")),
        ("Cost", shown),
    )
    return [{"name": name, "value": plain(value, 200)} for name, value in rows if value]


def counts(link: Link) -> dict[str, Any]:
    agents = link.items["agents"].values()
    findings = link.items["vulnerabilities"].values()
    severities = [str(finding.get("severity", "")).lower() for finding in findings]
    return {
        "agents": len(agents),
        "running": sum(agent.get("status") == "running" for agent in agents),
        "findings": len(severities),
        "severities": [
            {"name": name, "count": severities.count(name)}
            for name in SEVERITIES
            if name in severities
        ],
    }


def card(approval: dict[str, Any], answered: Collection[str], *, first: bool) -> dict[str, Any]:
    wording = wording_for(approval.get("category"))
    return {
        "key": card_key(approval),
        "id": approval["approval_id"],
        "agent": plain(approval.get("agent_name") or "An agent", 60),
        "title": wording.title,
        "allow": wording.allow,
        "presets": [preset._asdict() for preset in wording.presets],
        "reason": plain(approval.get("reason"), 400),
        "summary": str(approval.get("summary") or ""),
        "truncated": bool(approval["truncated"]),
        "first": first,
        "answered": approval["approval_id"] in answered,
    }


def time_left(approval: dict[str, Any], on_timeout: str, now: datetime | None = None) -> str:
    try:
        until = datetime.fromisoformat(str(approval.get("expires_at")))
    except ValueError:
        return ""
    if until.tzinfo is None:
        until = until.replace(tzinfo=UTC)
    left = max(0, round((until - (now or datetime.now(UTC))).total_seconds()))
    if left > 86400:
        return ""
    verb = "Runs" if on_timeout == "allow" else "Blocked"
    return f"{verb} without an answer in {left // 60}:{left % 60:02d}"


def snapshot(link: Link) -> dict[str, Any]:
    """Everything the window needs, detached from the connection that goes on changing."""
    state = link.state or {}
    waiting = state.get("pending_approvals", [])
    on_timeout = state.get("approval_on_timeout", "block")
    errors = (link.problem, state.get("error"), state.get("review_error"))
    return {
        "view": {
            "status": status(link),
            "mood": mood(link),
            "facts": facts(link),
            "counts": counts(link),
            "errors": [str(error) for error in errors if error],
            "over": is_over(link),
            "setup": bool(state.get("setup")),
            "signIn": bool(state.get("sign_in")),
            "connected": link.connection == "open",
            "more": state.get("pending_approval_count", 0) - len(waiting),
        },
        "cards": [
            card(item, link.answered, first=place == 0) for place, item in enumerate(waiting)
        ],
        "deadlines": {item["approval_id"]: (item, on_timeout) for item in waiting},
    }
