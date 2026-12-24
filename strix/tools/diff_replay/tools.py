"""``diff_replay`` tool: replay captured requests as other identities via the proxy.

Results are mirrored to ``{state_dir}/authz_matrix.json`` (one entry per
request, latest run wins) and every candidate becomes a ``needs_follow_up``
coverage row, so an unconfirmed lead cannot silently drop out of the report.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

from agents import RunContextWrapper, function_tool

from strix.core.action_approvals import check_action
from strix.core.retest import as_list, as_mapping
from strix.llm.sign_in import deadline_stops_for_sign_in
from strix.tools.coverage.tools import caller_identity, record_coverage_entry
from strix.tools.diff_replay.engine import CANDIDATE_VERDICTS, MIN_PRIVATE_VALUES, run_diff_replay
from strix.tools.lead_changes import leads_changed
from strix.tools.proxy import tools as proxy_tools
from strix.tools.proxy.replay_transport import ProxyTransport


__all__ = ["ProxyTransport", "diff_replay", "get_authz_matrix"]


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

AUTHZ_MATRIX_FILENAME = "authz_matrix.json"
_TOOL_TIMEOUT_SECONDS = 600

_lock = threading.RLock()
_matrix: dict[str, dict[str, Any]] = {}
_path: Path | None = None

_RISK_AREAS = {
    "other_identity_gets_owner_data": "authorization: another identity gets the owner's data",
    "same_data_without_login": "authentication: same data without login",
    "partial_owner_data": "authorization: another identity gets part of the owner's data",
}
GUIDANCE = {
    "other_identity_gets_owner_data": (
        "Likely IDOR/BOLA: another identity received the owner's data. Confirm it is "
        "really the owner's private data (not shared or public by design), then report it."
    ),
    "same_data_without_login": (
        "The response is the same without any credentials. Public by design (catalogue, "
        "marketing page) -> close the coverage row as not_applicable. Personal or tenant "
        "data -> missing authentication, report it."
    ),
    "partial_owner_data": (
        "Another identity, or a visitor without a login, received some of the owner's "
        "values for this object. Look at which ones: private fields (contact, address, "
        "payment, internal ids) -> excessive data exposure or partial BOLA, report it. "
        "Shared or public values -> close the row."
    ),
    "public": "The captured request carries no credentials, so there is nothing to swap.",
    "enforced": "Every identity that was compared was denied; the results name them.",
    "scoped_to_caller": (
        "Other identities got a successful but different response: usually their own data. "
        "Check whether an id in the request was simply ignored."
    ),
    "inconclusive": (
        "No clear signal, not a negative result: read the note and the per-identity results. "
        "partial_overlap means some of the owner's values came back."
    ),
}


def hydrate_authz_matrix(state_dir: Path | None) -> None:
    """Reset the matrix and reload what a resumed run already recorded."""
    global _path  # noqa: PLW0603
    with _lock:
        leads_changed()
        _matrix.clear()
        _path = state_dir / AUTHZ_MATRIX_FILENAME if state_dir is not None else None
        if _path is None or not _path.exists():
            return
        try:
            data: Any = json.loads(_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            aside = _path.with_name(_path.name + ".corrupt")
            try:
                _path.replace(aside)
            except OSError:
                aside = _path
            logger.exception("authz matrix at %s is unreadable; kept as %s", _path, aside)
            return
        for raw in as_list(data):
            entry = as_mapping(raw)
            if entry is not None and isinstance(entry.get("request_id"), str):
                _matrix[entry["request_id"]] = dict(entry)


def get_authz_matrix() -> list[dict[str, Any]]:
    with _lock:
        return [dict(entry) for entry in _matrix.values()]


def _store(targets: list[dict[str, Any]]) -> None:
    tested_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    with _lock:
        leads_changed()
        for target in targets:
            if target.get("verdict") != "skipped":
                _matrix[str(target["request_id"])] = {**target, "tested_at": tested_at}
        if _path is None:
            return
        try:
            _path.parent.mkdir(parents=True, exist_ok=True)
            tmp = _path.with_name(f".{_path.name}.tmp")
            tmp.write_text(json.dumps(list(_matrix.values()), default=str), encoding="utf-8")
            tmp.replace(_path)
        except OSError:
            logger.exception("could not persist the authz matrix to %s", _path)


def coverage_key(target: dict[str, Any]) -> tuple[str, str] | None:
    """The surface and risk area of the coverage row a candidate verdict opens."""
    verdict = str(target.get("verdict") or "")
    if verdict not in _RISK_AREAS or not target.get("method") or not target.get("url"):
        return None
    surface = f"{target['method']} {urlsplit(str(target['url'])).path}"
    return surface, _RISK_AREAS[verdict] + " (diff_replay)"


def _record_candidates(ctx: RunContextWrapper[Any], targets: list[dict[str, Any]]) -> list[str]:
    raw_context: object = ctx.context
    inner = cast("dict[str, Any]", raw_context) if isinstance(raw_context, dict) else {}
    if not inner.get("coverage_tools", True):
        return []
    agent_id, agent_name = caller_identity(ctx)
    entry_ids: list[str] = []
    for target in targets:
        verdict = target.get("verdict")
        if verdict not in CANDIDATE_VERDICTS or not target.get("names_object", True):
            continue  # without an object id, shared values are not worth a row
        partial = verdict == "partial_owner_data"
        what = "part of the owner's data" if partial else "the owner's data"
        leaks = [
            f"{r['identity']}"
            + (f" (replay {r['replay_request_id']})" if r.get("replay_request_id") else "")
            for r in target.get("results", [])
            if (
                r.get("private_values", 0) >= MIN_PRIVATE_VALUES
                if partial
                else r["access"] == "same_data"
            )
        ]
        key = coverage_key(target)
        if key is None:
            continue
        recorded = record_coverage_entry(
            surface=key[0],
            risk_area=key[1],
            outcome="needs_follow_up",
            evidence=(
                f"diff_replay on request {target['request_id']}: {', '.join(leaks)} received "
                f"{what}. Confirm and report, or close with the reason."
            ),
            agent_id=agent_id,
            agent_name=agent_name,
        )
        if recorded.get("success"):
            entry_ids.append(str(recorded["entry_id"]))
    return entry_ids


@deadline_stops_for_sign_in
@function_tool(strict_mode=False, timeout=_TOOL_TIMEOUT_SECONDS)
async def diff_replay(
    ctx: RunContextWrapper[Any],
    request_ids: list[str],
    identities: list[str],
    include_unsafe_methods: bool = False,
) -> str:
    """Replay captured requests as other identities and compare the responses.

    The fast, systematic way to test authorization (IDOR/BOLA, missing
    authentication) across many endpoints: capture each request once as its
    owner, log in as a second user, then run this instead of hand-editing
    cookies per request.

    Args:
        request_ids: Captured requests to test (from ``list_requests``), each
            made by the identity that owns the data.
        identities: Who to replay them as: ``"anonymous"`` and/or the id of
            any captured request made *by* that identity (its cookies and
            auth headers are reused, so no secret is needed). Pass a recent
            request: an identity whose own request no longer works is
            reported as unusable rather than read as "access denied".
        include_unsafe_methods: Also replay POST/PUT/PATCH/DELETE requests.
            Each such replay changes state as another user and goes through
            the action check; at most 20 per call. Off by default.

    Each request is replayed twice as its owner (baseline, and to ignore
    fields that change by themselves), then once per identity: at most 60
    requests per call. Verdicts per request:

    - ``other_identity_gets_owner_data``: likely IDOR/BOLA.
    - ``same_data_without_login``: public by design or missing authentication.
    - ``partial_owner_data``: some of the owner's values; check which ones.
    - ``enforced`` / ``scoped_to_caller`` / ``public`` / ``inconclusive``.

    Candidates are added to the coverage ledger as ``needs_follow_up``: confirm
    and report them, or close them with the reason. Results are kept in
    ``authz_matrix.json``.
    """
    try:
        client = await proxy_tools.ctx_client(ctx)
        if client is None:
            return proxy_tools.no_client_error()

        async def approve(arguments: dict[str, Any]) -> str | None:
            # Checked as a repeat_request: it is one, sent as another identity.
            return await check_action(ctx, "repeat_request", arguments)

        result = await run_diff_replay(
            ProxyTransport(client),
            list(request_ids),
            list(identities),
            include_unsafe_methods=include_unsafe_methods,
            approve=approve,
        )
        await asyncio.to_thread(_store, result["targets"])
        result["coverage_rows"] = _record_candidates(ctx, result["targets"])
        result["guidance"] = {
            verdict: GUIDANCE[verdict]
            for verdict in dict.fromkeys(t.get("verdict") for t in result["targets"])
            if verdict in GUIDANCE
        }
        result["success"] = True
        return json.dumps(result, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001 - returned to the agent like every proxy tool
        return proxy_tools.tool_error("diff_replay", exc)
