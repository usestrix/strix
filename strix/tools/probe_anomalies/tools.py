"""``probe_anomalies`` tool: differential input probing of one captured request.

Results are mirrored to ``{state_dir}/anomalies.json`` (one entry per request,
latest run wins). Confirmed high-tier anomalies become ``needs_follow_up``
coverage rows; everything else is context for the agent and stays out of the
ledger.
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
from strix.tools.lead_changes import leads_changed
from strix.tools.probe_anomalies.engine import run_probe_anomalies
from strix.tools.proxy import tools as proxy_tools
from strix.tools.proxy.replay_transport import ProxyTransport


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

ANOMALIES_FILENAME = "anomalies.json"
_TOOL_TIMEOUT_SECONDS = 600

_lock = threading.RLock()
_results: dict[str, dict[str, Any]] = {}
_path: Path | None = None

GUIDANCE = {
    "server_error": (
        "The input crashed the handler. Find out what it reached (query, parser, template) "
        "and whether it is exploitable, or close the row with the reason."
    ),
    "error_signature": (
        "Database, template or parser error text appeared. Test the matching class "
        "(SQL/NoSQL injection, SSTI, XXE) on this input specifically."
    ),
    "template_evaluated": "A template expression was evaluated server-side: test for SSTI.",
    "duplicate_last_wins": (
        "With the parameter sent twice the server used the second value. Check whether "
        "validation reads the first one (parameter pollution), e.g. on role or price fields."
    ),
    "normalized_echo": (
        "The server folded the input to another string (Unicode normalization). Test "
        "uniqueness checks: register or rename to a lookalike of an existing account."
    ),
    "negative_accepted": (
        "A negative number flowed into a computed result. Test business logic: totals, "
        "balances, refunds, quantities."
    ),
    "verbose_validation": (
        "Validation errors leak internals (framework/stack text). Informational unless "
        "they disclose secrets or paths."
    ),
    "shape_change": "The JSON structure changed: the input steers which fields come back.",
    "status_change": "The input changed the status in an unexpected way.",
}


_LOW_TIER = frozenset({"verbose_validation", "shape_change", "status_change"})


def hydrate_anomalies(state_dir: Path | None) -> None:
    """Reset the results and reload what a resumed run already recorded."""
    global _path  # noqa: PLW0603
    with _lock:
        leads_changed()
        _results.clear()
        _path = state_dir / ANOMALIES_FILENAME if state_dir is not None else None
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
            logger.exception("anomaly results at %s are unreadable; kept as %s", _path, aside)
            return
        for raw in as_list(data):
            entry = as_mapping(raw)
            if entry is not None and isinstance(entry.get("request_id"), str):
                _results[entry["request_id"]] = dict(entry)


def get_anomalies() -> list[dict[str, Any]]:
    with _lock:
        return [dict(entry) for entry in _results.values()]


def _store(result: dict[str, Any]) -> None:
    if result.get("status") not in {"done", "aborted"}:
        return
    tested_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    with _lock:
        leads_changed()
        _results[str(result["request_id"])] = {**result, "tested_at": tested_at}
        if _path is None:
            return
        try:
            _path.parent.mkdir(parents=True, exist_ok=True)
            tmp = _path.with_name(f".{_path.name}.tmp")
            tmp.write_text(json.dumps(list(_results.values()), default=str), encoding="utf-8")
            tmp.replace(_path)
        except OSError:
            logger.exception("could not persist anomaly results to %s", _path)


def coverage_key(
    result: dict[str, Any], anomaly: dict[str, Any], signal: str
) -> tuple[str, str] | None:
    """The surface and risk area of the coverage row a signal opens, or None."""
    if not anomaly.get("confirmed") or signal not in GUIDANCE or signal in _LOW_TIER:
        return None
    surface = f"{result.get('method', '')} {urlsplit(str(result.get('url', ''))).path}".strip()
    return surface, f"anomaly: {signal} at {anomaly['point']} (probe_anomalies)"


def _record_candidates(ctx: RunContextWrapper[Any], result: dict[str, Any]) -> list[str]:
    raw_context: object = ctx.context
    inner = cast("dict[str, Any]", raw_context) if isinstance(raw_context, dict) else {}
    if not inner.get("coverage_tools", True):
        return []
    agent_id, agent_name = caller_identity(ctx)
    entry_ids: list[str] = []
    seen: set[tuple[str, str]] = set()
    for anomaly in result.get("anomalies", []):
        for signal in anomaly.get("signals", []):
            name = signal["signal"]
            key = coverage_key(result, anomaly, name)
            if key is None or (anomaly["point"], name) in seen:
                continue
            seen.add((anomaly["point"], name))
            replay = anomaly.get("replay_request_id")
            recorded = record_coverage_entry(
                surface=key[0],
                risk_area=key[1],
                outcome="needs_follow_up",
                evidence=(
                    f"probe_anomalies on request {result['request_id']}: {anomaly['mutation']} "
                    f"at {anomaly['point']} -> {signal['detail']}"
                    + (f" (replay {replay})" if replay else "")
                    + ". Confirm and report, or close with the reason."
                ),
                agent_id=agent_id,
                agent_name=agent_name,
            )
            if recorded.get("success"):
                entry_ids.append(str(recorded["entry_id"]))
    return entry_ids


@deadline_stops_for_sign_in
@function_tool(strict_mode=False, timeout=_TOOL_TIMEOUT_SECONDS)
async def probe_anomalies(
    ctx: RunContextWrapper[Any],
    request_id: str,
    params: list[str] | None = None,
    families: list[str] | None = None,
    max_requests: int = 60,
    include_unsafe_methods: bool = False,
) -> str:
    """Probe one captured request's inputs for abnormal server behaviour.

    Finds inputs worth a closer look without knowing the vulnerability class
    in advance: each query, form, JSON and path-id input gets small fixed
    mutations (quote, template marker, type flip, duplicated parameter,
    boundary numbers, Unicode lookalike, ...) and every answer is compared
    with three unchanged replays. Use it on requests with parameters before
    hand-testing them; then test the flagged inputs specifically.

    Args:
        request_id: A captured request (from ``list_requests``) with inputs.
        params: Only probe these parameter names (default: all inputs, most
            interesting names first; credential-like inputs are never touched).
        families: Limit to ``syntax``, ``template``, ``type``, ``boundary``,
            ``structure``, ``encoding`` (default: all).
        max_requests: Request budget for this call, 8-60 (default 60).
        include_unsafe_methods: Also probe POST/PUT/PATCH/DELETE requests.
            Every send changes state, the three unchanged baseline replays
            included, and goes through the action check; at most 20 sends.
            Off by default.

    Signals, high tier first: ``server_error``, ``error_signature``,
    ``template_evaluated``, ``duplicate_last_wins``, ``normalized_echo``,
    ``negative_accepted``; low tier: ``verbose_validation``, ``shape_change``,
    ``status_change``. A 4xx after a type or boundary change is normal
    validation and is not reported. High-tier anomalies are re-sent once;
    confirmed ones become ``needs_follow_up`` coverage rows. A 429 or a WAF
    block stops the run (``aborted``): call ``target_health`` before retrying.
    Results are kept in ``anomalies.json``.
    """
    try:
        client = await proxy_tools.ctx_client(ctx)
        if client is None:
            return proxy_tools.no_client_error()

        async def approve(arguments: dict[str, Any]) -> str | None:
            return await check_action(ctx, "repeat_request", arguments)

        result = await run_probe_anomalies(
            ProxyTransport(client),
            request_id,
            params=list(params) if params else None,
            families=list(families) if families else None,
            max_requests=int(max_requests),
            include_unsafe_methods=include_unsafe_methods,
            approve=approve,
        )
        await asyncio.to_thread(_store, result)
        result["coverage_rows"] = _record_candidates(ctx, result)
        names = dict.fromkeys(
            signal["signal"]
            for anomaly in result.get("anomalies", [])
            for signal in anomaly.get("signals", [])
        )
        result["guidance"] = {name: GUIDANCE[name] for name in names if name in GUIDANCE}
        if result.get("aborted"):
            result["guidance"]["aborted"] = (
                "The target started blocking or rate limiting: call target_health and slow "
                "down before probing further."
            )
        if result.get("refused_probes"):
            result["guidance"]["refused_probes"] = (
                f"{result['refused_probes']} probe(s) got 403/406 that the unchanged request "
                "does not get. A WAF may have stopped them before the application: do not "
                "count them as a negative result."
            )
        result["success"] = True
        return json.dumps(result, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001 - returned to the agent like every proxy tool
        return proxy_tools.tool_error("probe_anomalies", exc)
