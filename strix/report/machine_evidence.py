"""Client-facing rendering of machine-checked evidence on a report.

The report tool (``strix.tools.reporting.machine_evidence``) stores a snapshot
of each cited proof. Only verified items are rendered here, and only from their
structured fields, so no target-controlled text reaches a client report.
"""

from __future__ import annotations

from typing import Any

from strix.core.retest import as_list, as_mapping


def verified_items(report: dict[str, Any]) -> list[dict[str, Any]]:
    """The machine-checked items a client-facing rendering may show."""
    items = (as_mapping(raw) for raw in as_list(report.get("machine_evidence")))
    return [i for i in items if i is not None and i.get("verified") is True]


def merge_machine_evidence(old: Any, new: Any) -> list[dict[str, Any]]:
    """Verified items of both lists, one per ``(kind, ref)``; the newer one wins."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for item in [
        *verified_items({"machine_evidence": old}),
        *verified_items({"machine_evidence": new}),
    ]:
        merged[(str(item.get("kind")), str(item.get("ref")))] = item
    return list(merged.values())


_AUTHZ_TEXT = {
    "other_identity_gets_owner_data": "another identity received the owner's data",
    "same_data_without_login": "the same data was returned without logging in",
}


def describe_item(item: dict[str, Any]) -> str:
    """One line stating exactly what was observed, nothing more."""
    detail = as_mapping(item.get("detail")) or {}
    if item.get("kind") == "oast":
        protocols = "/".join(str(p).upper() for p in as_list(detail.get("protocols")))
        hits = detail.get("hits", 0)
        text = f"{protocols or 'callback'} interaction with tag `{item.get('ref')}` ({hits} total)"
        if detail.get("remote"):
            text += f", first from {detail['remote']}"
        if detail.get("first_seen"):
            text += f" at {detail['first_seen']}"
        return text
    verdict = str(detail.get("verdict") or "")
    text = _AUTHZ_TEXT.get(verdict, verdict.replace("_", " "))
    return f"Replay of request {item.get('ref')} under other identities: {text}"
