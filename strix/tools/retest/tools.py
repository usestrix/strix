"""Re-test ledger: one verdict per finding of the earlier run.

Active only in re-test mode (``--retest``). The runner calls
``configure_retest_ledger`` with the ids being re-tested and gives every agent
``record_retest_result``. Verdicts are mirrored to
``{state_dir}/retest_results.json`` so ``--resume`` keeps them; the report
state turns them into ``retest.json`` in the run directory.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix.core.retest import RETEST_STATUSES, as_mapping


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_lock = threading.RLock()
_results: dict[str, dict[str, Any]] = {}
_expected_ids: set[str] = set()
_path: Path | None = None
_MAX_EVIDENCE_CHARS = 4000


def configure_retest_ledger(state_dir: Path | None, finding_ids: list[str]) -> None:
    """Start (or resume) the ledger for these finding ids."""
    global _path  # noqa: PLW0603
    with _lock:
        _results.clear()
        _expected_ids.clear()
        _expected_ids.update(finding_ids)
        _path = state_dir / "retest_results.json" if state_dir is not None else None
        if _path is None or not _path.exists():
            return
        try:
            data: Any = json.loads(_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            # Keep the unreadable file: the next save would otherwise overwrite it.
            aside = _path.with_name(_path.name + ".corrupt")
            try:
                _path.replace(aside)
            except OSError:
                aside = _path
            logger.exception(
                "retest results at %s are unreadable; kept as %s, starting empty", _path, aside
            )
            return
        for key, value in (as_mapping(data) or {}).items():
            entry = as_mapping(value)
            if key in _expected_ids and entry is not None:
                _results[key] = entry


def get_retest_results() -> dict[str, dict[str, Any]]:
    with _lock:
        return {key: dict(value) for key, value in _results.items()}


def _persist_locked() -> None:
    if _path is None:
        return
    try:
        _path.parent.mkdir(parents=True, exist_ok=True)
        tmp = _path.with_name(f".{_path.name}.tmp")
        tmp.write_text(json.dumps(_results, ensure_ascii=False, default=str), encoding="utf-8")
        tmp.replace(_path)
    except OSError:
        logger.exception("could not persist retest results to %s", _path)


def _caller(ctx: RunContextWrapper[Any]) -> tuple[str | None, str | None]:
    inner = as_mapping(ctx.context) or {}
    agent_id = inner.get("agent_id")
    names = as_mapping(getattr(inner.get("coordinator"), "names", None)) or {}
    agent_name = names.get(agent_id) if isinstance(agent_id, str) else None
    return (
        agent_id if isinstance(agent_id, str) else None,
        agent_name if isinstance(agent_name, str) else None,
    )


def record_result(
    finding_id: str,
    status: str,
    evidence: str,
    new_report_id: str = "",
    *,
    agent_id: str | None = None,
    agent_name: str | None = None,
    only_first: bool = False,
) -> dict[str, Any]:
    """Store one verdict; returns ``{"success": ...}`` with an error or the entry.

    With ``only_first`` a verdict that is already there stays.
    """
    finding_id = finding_id.strip()
    status = status.strip().lower()
    evidence = evidence.strip()
    with _lock:
        if not _expected_ids:
            return {
                "success": False,
                "error": "This run is not a re-test; there is nothing to record.",
            }
        if finding_id not in _expected_ids:
            return {
                "success": False,
                "error": f"Unknown finding id '{finding_id}'. Re-test ids: "
                + ", ".join(sorted(_expected_ids)),
            }
        if status not in RETEST_STATUSES:
            return {
                "success": False,
                "error": f"status must be one of: {', '.join(RETEST_STATUSES)}",
            }
        if only_first and finding_id in _results:
            return {"success": False, "error": f"'{finding_id}' already has a verdict."}
        if not evidence:
            return {"success": False, "error": "evidence is required: say how you know."}
        if status == "still_vulnerable" and not new_report_id.strip():
            note = (
                "Recorded. File the finding again with the vulnerability report tool and "
                "call record_retest_result once more with new_report_id."
            )
        else:
            note = "Recorded."
        previous = _results.get(finding_id)
        entry: dict[str, Any] = {
            "status": status,
            "evidence": evidence[:_MAX_EVIDENCE_CHARS],
            "recorded_at": datetime.now(UTC).isoformat(),
        }
        if new_report_id.strip():
            entry["new_report_id"] = new_report_id.strip()
        if agent_id:
            entry["agent_id"] = agent_id
        if agent_name:
            entry["agent_name"] = agent_name
        _results[finding_id] = entry
        _persist_locked()
        remaining = sorted(_expected_ids - set(_results))
    result: dict[str, Any] = {"success": True, "message": note, "finding_id": finding_id}
    if previous:
        result["replaced_status"] = previous.get("status")
    result["remaining_without_verdict"] = remaining
    return result


@function_tool(timeout=30)
async def record_retest_result(
    ctx: RunContextWrapper[Any],
    finding_id: str,
    status: str,
    evidence: str,
    new_report_id: str = "",
) -> str:
    """Record the verdict for one finding from the earlier run being re-tested.

    Call once per finding listed under "Re-test Mode" in your task. Calling
    again for the same id replaces the earlier verdict.

    Statuses:

    - ``fixed`` — the reported attack fails, and so do obvious variants
      (other parameters, encodings, methods, roles).
    - ``still_vulnerable`` — you reproduced it. Also file it again with the
      vulnerability report tool and pass that report's id as
      ``new_report_id``.
    - ``not_reproducible`` — it cannot be tested as reported: the endpoint,
      feature, or precondition is gone.
    - ``inconclusive`` — you could not reach a verdict (missing access, the
      target was down). Say what is missing.

    Args:
        finding_id: The earlier finding's id, as shown in brackets in the task.
        status: ``fixed``, ``still_vulnerable``, ``not_reproducible``, or
            ``inconclusive``.
        evidence: What you did and what you saw: the request, the response,
            the control that now blocks it. A sentence or two.
        new_report_id: For ``still_vulnerable``, the id of the report you filed
            in this run.
    """
    agent_id, agent_name = _caller(ctx)
    result = await asyncio.to_thread(
        record_result,
        finding_id,
        status,
        evidence,
        new_report_id,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)
