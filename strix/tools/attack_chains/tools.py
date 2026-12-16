"""Attack-chain ledger for the root agent, mirrored to {state_dir}/attack_chains.json.

The runner calls ``hydrate_attack_chains`` at scan start (which also resets
the ledger), the root agent records chains with ``record_attack_chain``, and
the report state turns them into ``attack_chains.json`` plus an "Attack
Chains" report section.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix.core.retest import as_list, as_mapping
from strix.report.attack_chains import MAX_CHAINS, cap_untested_severity, validate_chain
from strix.report.state import get_global_report_state


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_lock = threading.RLock()
_chains: dict[str, dict[str, Any]] = {}
_path: Path | None = None


def hydrate_attack_chains(state_dir: Path | None) -> None:
    """Reset the ledger and reload chains a resumed run already recorded."""
    global _path  # noqa: PLW0603
    with _lock:
        _chains.clear()
        _path = state_dir / "attack_chains.json" if state_dir is not None else None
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
                "attack chains at %s are unreadable; kept as %s, starting empty", _path, aside
            )
            return
        for raw in as_list(data):
            entry = as_mapping(raw)
            if entry is not None and isinstance(entry.get("id"), str):
                _chains[entry["id"]] = dict(entry)


def get_attack_chains() -> list[dict[str, Any]]:
    with _lock:
        return [dict(chain) for chain in _chains.values()]


def _persist_locked() -> None:
    if _path is None:
        return
    try:
        _path.parent.mkdir(parents=True, exist_ok=True)
        tmp = _path.with_name(f".{_path.name}.tmp")
        tmp.write_text(
            json.dumps(list(_chains.values()), ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        tmp.replace(_path)
    except OSError:
        logger.exception("could not persist attack chains to %s", _path)


def _next_id_locked() -> str:
    numbers = [
        int(key.removeprefix("chain-"))
        for key in _chains
        if key.startswith("chain-") and key.removeprefix("chain-").isdigit()
    ]
    return f"chain-{max(numbers, default=0) + 1:03d}"


def _filed_reports() -> dict[str, str]:
    """Filed report id -> its severity."""
    state = get_global_report_state()
    if state is None:
        return {}
    return {
        str(r["id"]): str(r.get("severity") or "").lower()
        for r in state.vulnerability_reports
        if r.get("id")
    }


def record_chain(
    *,
    title: str,
    steps: list[str],
    report_ids: list[str],
    impact: str,
    severity: str,
    chain_id: str = "",
    known_report_ids: set[str],
    demonstrated: bool = False,
    evidence: str = "",
    report_severities: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Add a chain, or replace ``chain_id``; returns ``{"success": ...}``."""
    chain, error = validate_chain(
        title=title,
        steps=steps,
        report_ids=report_ids,
        impact=impact,
        severity=severity,
        known_report_ids=known_report_ids,
        demonstrated=demonstrated,
        evidence=evidence,
    )
    if chain is None:
        return {"success": False, "error": error}
    capped_from = ""
    if not demonstrated and report_severities:
        capped = cap_untested_severity(
            chain["severity"], [report_severities.get(rid, "") for rid in chain["report_ids"]]
        )
        if capped != chain["severity"]:
            capped_from, chain["severity"] = chain["severity"], capped
    chain_id = chain_id.strip()
    with _lock:
        if chain_id and chain_id not in _chains:
            return {
                "success": False,
                "error": f"Unknown chain id '{chain_id}'. Omit chain_id to record a new chain.",
            }
        if not chain_id:
            duplicate = next(
                (
                    key
                    for key, existing in _chains.items()
                    if existing.get("report_ids") == chain["report_ids"]
                ),
                None,
            )
            if duplicate is not None:
                return {
                    "success": False,
                    "error": f"{duplicate} already links these findings in this order; "
                    "pass chain_id to revise it.",
                }
            if len(_chains) >= MAX_CHAINS:
                return {"success": False, "error": f"At most {MAX_CHAINS} chains per scan."}
            chain_id = _next_id_locked()
        chain["id"] = chain_id
        chain["recorded_at"] = datetime.now(UTC).isoformat()
        replaced = chain_id in _chains
        _chains[chain_id] = chain
        _persist_locked()
    result: dict[str, Any] = {"success": True, "chain_id": chain_id, "replaced": replaced}
    if capped_from:
        result["note"] = (
            f"Severity lowered from {capped_from} to {chain['severity']}: the chain was not "
            "demonstrated end to end, so it is rated no higher than its strongest finding. "
            "Run the combined path and revise it with chain_id, demonstrated=true and the "
            "evidence to rate it higher."
        )
    return result


@function_tool(timeout=30)
async def record_attack_chain(
    ctx: RunContextWrapper[Any],
    title: str,
    report_ids: list[str],
    steps: list[str],
    impact: str,
    severity: str,
    demonstrated: bool,
    evidence: str = "",
    chain_id: str = "",
) -> str:
    """Record how several filed findings combine into one larger attack.

    For the root agent, once findings are in. Look across ``list_reports``
    for links that feed each other: an information leak that supplies the
    id an IDOR needs, an XSS that rides a missing CSRF check to an admin
    action, an SSRF that reaches cloud metadata credentials, a weak reset
    flow plus user enumeration. Record a chain only when each step is
    backed by a filed finding or by testing you did.

    Run the combined path before recording it: use what the first finding
    hands over (the session, token, ids or file) in the next step, and set
    ``demonstrated`` with the ``evidence``. A chain you could not run is
    recorded with ``demonstrated=false``: the report shows it as not
    demonstrated, and its severity is lowered to its strongest finding's.

    The chain gets its own severity, which may be higher than any single
    finding in it when it was demonstrated. It appears in the report under "Attack Chains" and in
    ``attack_chains.json``. Revise a chain by passing its ``chain_id``.

    Args:
        title: Short name of the end-to-end attack, e.g. "Account takeover
            via leaked reset tokens".
        report_ids: The filed findings in attack order (``vuln-0003`` ...),
            at least two.
        steps: What the attacker does at each link, in order, one sentence
            each, naming the finding used.
        impact: What the attacker ends up with, and who is affected.
        severity: ``critical``, ``high``, ``medium``, or ``low`` for the
            chain as a whole.
        demonstrated: True only when you ran the combined path end to end
            and each step worked with what the previous one produced.
        evidence: Required when ``demonstrated``: the proxy request ids or
            commands that ran the path, and what each returned.
        chain_id: To revise an earlier chain, its id (``chain-001``).
    """
    del ctx
    filed = await asyncio.to_thread(_filed_reports)
    result = await asyncio.to_thread(
        lambda: record_chain(
            title=title,
            steps=steps,
            report_ids=report_ids,
            impact=impact,
            severity=severity,
            chain_id=chain_id,
            known_report_ids=set(filed),
            demonstrated=demonstrated,
            evidence=evidence,
            report_severities=filed,
        )
    )
    return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def list_attack_chains(ctx: RunContextWrapper[Any]) -> str:
    """List the attack chains recorded so far in this scan, with their ids."""
    del ctx
    return json.dumps({"chains": get_attack_chains()}, ensure_ascii=False, default=str)
