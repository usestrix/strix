"""What a report's machine-checked evidence changes outside the report.

Two follow-ups of a filed report, both best effort:

* Request ids: a verified ``diff_replay`` result names the replay in which
  another identity got the owner's data. That replay is added to the report's
  ``http_exchange_ids`` (after the agent's own ids, within the cap, only if the
  proxy project still knows it), so the rendered report shows the exchange that
  proves the finding.
* Coverage: the ``needs_follow_up`` row ``diff_replay`` opened for a request is
  closed as ``reported`` once a report proves it. A report whose callback tags
  have not fired yet leaves one open row, so a late callback is not forgotten;
  a later revision that verifies a tag closes it.

Nothing here can make filing fail: every step is skipped when it cannot be done.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from strix.core.retest import as_list, as_mapping
from strix.tools.coverage.tools import (
    find_coverage_entry,
    record_coverage_entry,
    update_coverage_entry,
)
from strix.tools.diff_replay.tools import coverage_key, get_authz_matrix


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable


logger = logging.getLogger(__name__)

OAST_RISK_AREA = "late OAST callback (oast)"


def _verified(items: list[dict[str, Any]] | None, kind: str) -> list[dict[str, Any]]:
    return [i for i in items or [] if i.get("kind") == kind and i.get("verified")]


def _matrix_entries(items: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """The authz matrix entries behind the verified ``diff_replay`` references."""
    refs = [str(i["ref"]) for i in _verified(items, "authz")]
    if not refs:
        return []
    matrix = {str(e.get("request_id")): e for e in get_authz_matrix()}
    return [matrix[ref] for ref in refs if ref in matrix]


def _replay_ids(items: list[dict[str, Any]] | None) -> list[str]:
    """One proving replay per verified reference, in the order they were cited."""
    ids: list[str] = []
    for entry in _matrix_entries(items):
        for result in as_list(entry.get("results")):
            row = as_mapping(result) or {}
            replay = str(row.get("replay_request_id") or "").strip()
            if row.get("access") == "same_data" and replay.isdigit():
                if replay not in ids:
                    ids.append(replay)
                break
    return ids


async def with_replay_exchanges(
    base: list[str],
    items: list[dict[str, Any]] | None,
    *,
    cap: int,
    known_ids: Callable[[list[str]], Awaitable[set[str]]],
) -> list[str] | None:
    """``base`` plus the proving replays the proxy project still knows, within
    ``cap``; ``None`` when that adds nothing."""
    candidates = [i for i in _replay_ids(items) if i not in base][: max(cap - len(base), 0)]
    if not candidates:
        return None
    try:
        known = await known_ids(candidates)
    except Exception:  # noqa: BLE001 - automatic ids are only added when confirmed
        logger.warning("Could not confirm diff_replay replay ids", exc_info=True)
        return None
    added = [i for i in candidates if i in known]
    return [*base, *added] if added else None


def _close(
    key: tuple[str, str], evidence: str, agent_id: str | None, agent_name: str | None
) -> str | None:
    found = find_coverage_entry(*key)
    if found is None or found[1] != "needs_follow_up":
        return None
    moved = update_coverage_entry(
        entry_id=found[0],
        outcome="reported",
        evidence=evidence,
        agent_id=agent_id,
        agent_name=agent_name,
        expected_outcome="needs_follow_up",
    )
    return found[0] if moved.get("success") else None


def _oast_key(report_id: str) -> tuple[str, str]:
    return f"report {report_id}", OAST_RISK_AREA


def link_coverage(
    result: dict[str, Any],
    items: list[dict[str, Any]] | None,
    *,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]:
    """Close and open the coverage rows a filed report settles; adds
    ``coverage_closed`` / ``coverage_opened`` to ``result`` when it did."""
    report_id = str(result.get("report_id") or result.get("merged_into") or "")
    if not items or not result.get("success") or not report_id:
        return result
    note = f"Reported as {report_id} with machine-checked evidence."
    closed: list[str] = []
    opened: list[str] = []
    for entry in _matrix_entries(items):
        key = coverage_key(entry)
        entry_id = _close(key, note, agent_id, agent_name) if key else None
        if entry_id and entry_id not in closed:
            closed.append(entry_id)

    oast = [i for i in items if i.get("kind") == "oast"]
    pending = [str(i["ref"]) for i in oast if i.get("status") == "no_hits"]
    if any(i.get("verified") for i in oast):
        if entry_id := _close(_oast_key(report_id), note, agent_id, agent_name):
            closed.append(entry_id)
    elif pending:
        recorded = record_coverage_entry(
            surface=_oast_key(report_id)[0],
            risk_area=OAST_RISK_AREA,
            outcome="needs_follow_up",
            evidence=(
                f"Report {report_id} cites callback tags with no callback yet: "
                f"{', '.join(pending)}. Poll them later (oast.py poll) and pass them again as "
                "oast_tags to update_vulnerability_report once one fires, or close this row "
                "with the reason."
            ),
            agent_id=agent_id,
            agent_name=agent_name,
        )
        if recorded.get("success"):
            opened.append(str(recorded["entry_id"]))
    if closed:
        result["coverage_closed"] = closed
    if opened:
        result["coverage_opened"] = opened
    return result
