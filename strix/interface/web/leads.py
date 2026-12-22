"""Leads as the page shows them: what the agents' comparisons found, not findings yet.

Built only from the results of ``diff_replay`` and ``probe_anomalies`` and the
coverage rows they opened. Reading them costs no tokens and sends nothing to
the target.
"""

from __future__ import annotations

import functools
import logging
import re
from collections import defaultdict
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit

from strix.core.found_secrets import redact_data_for_report
from strix.core.retest import as_list, as_mapping
from strix.tools.coverage.tools import get_coverage_entries
from strix.tools.diff_replay import tools as diff_replay
from strix.tools.diff_replay.engine import ANONYMOUS, CANDIDATE_VERDICTS
from strix.tools.lead_changes import leads_version
from strix.tools.probe_anomalies import tools as probe_anomalies


if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

logger = logging.getLogger(__name__)

MAX_LEADS = 1_000
# How both tools end the evidence of a row they open.
_OPENED_BY_TOOL = "Confirm and report, or close with the reason."
_QUERY_VALUE_RE = re.compile(r"([?&;])([^=&;\s#]+)=([^&;\s#]+)")
_NAME_PART_RE = re.compile(r"[^a-zA-Z0-9]+|(?<=[a-z0-9])(?=[A-Z])")
# Whole words, so that ``author_id`` stays readable: object ids matter in this view.
_SECRET_PARTS = frozenset(
    [
        "auth",
        "authorization",
        "bearer",
        "credential",
        "credentials",
        "key",
        "otp",
        "pass",
        "pwd",
        "sid",
        "sig",
        "signature",
        "ticket",
    ]
)
_SECRET_RE = re.compile(
    r"token|passw|passphrase|secret|session|sessid|api_?key|jwt|csrf|xsrf|cookie|^code$", re.I
)

# Entries keep their place, because a changed order makes the server send all of them again.
_places: dict[str, int] = {}


class _Rows:
    """The coverage rows, by exact key and, for those the two tools opened, by surface."""

    def __init__(self, coverage: Iterable[dict[str, Any]]) -> None:
        self.by_key: dict[tuple[str, str], dict[str, Any]] = {}
        self.by_surface: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in coverage:
            surface, risk_area = key = _row_key(
                str(row.get("surface", "")), str(row.get("risk_area", ""))
            )
            self.by_key[key] = row
            if risk_area.endswith(("(diff_replay)", "(probe_anomalies)")):
                self.by_surface[surface].append(row)

    def still_open(self, tool: str, entry: dict[str, Any], shown: set[str]) -> list[dict[str, Any]]:
        """Open rows of earlier tests of this request that its latest result no longer shows."""
        surface = f"{entry.get('method')} {urlsplit(str(entry.get('url'))).path}"
        source = f"{tool} on request {entry.get('request_id')}:"
        return [
            {**_row(row, entry), "risk_area": str(row.get("risk_area") or "")}
            for row in self.by_surface[_row_key(surface, "")[0]]
            if row.get("outcome") == "needs_follow_up"
            and row["entry_id"] not in shown
            # Other requests to the same address have rows of their own.
            and any(
                source in str((as_mapping(state) or {}).get("evidence") or "")
                for state in (row, *as_list(row.get("history")))
            )
        ]


def leads() -> list[dict[str, Any]]:
    """Every tested request; new ones come last."""
    return _leads_at(leads_version())


@functools.lru_cache(maxsize=1)
def _leads_at(_version: int) -> list[dict[str, Any]]:
    """Kept until something changes, because every tab asks on every update."""
    items = build_leads(
        diff_replay.get_authz_matrix(), probe_anomalies.get_anomalies(), get_coverage_entries()
    )
    for item in items:
        _places.setdefault(item["id"], len(_places))
    return sorted(items, key=lambda item: _places[item["id"]])


def build_leads(
    matrix: Iterable[dict[str, Any]],
    anomalies: Iterable[dict[str, Any]],
    coverage: Iterable[dict[str, Any]],
) -> list[dict[str, Any]]:
    rows = _Rows(coverage)
    items = [_lead("access", _access, entry, rows) for entry in matrix]
    items += [_lead("anomaly", _anomaly, entry, rows) for entry in anomalies]
    if len(items) > MAX_LEADS:
        items = sorted(items, key=lambda item: str(item.get("tested_at")))[-MAX_LEADS:]
    return items


def _lead(
    kind: str,
    build: Callable[[dict[str, Any], _Rows], dict[str, Any]],
    entry: dict[str, Any],
    rows: _Rows,
) -> dict[str, Any]:
    # One request can be in both stores.
    base = {"id": f"{kind}:{entry.get('request_id')}", "kind": kind}
    try:
        shown = {
            **{
                key: str(entry.get(key) or "")
                for key in ("request_id", "method", "url", "note", "tested_at")
            },
            **build(entry, rows),
        }
        return {**without_secrets(shown), **base}
    except Exception:
        # Raising here would cut off every tab for as long as this entry exists.
        logger.exception("could not read lead %s", base["id"])
        return {**base, "damaged": True}


def _access(entry: dict[str, Any], rows: _Rows) -> dict[str, Any]:
    verdict = str(entry.get("verdict") or "")
    results = [_result(raw) for raw in as_list(entry.get("results"))]
    follow_up = _follow_up(diff_replay.coverage_key(entry), entry, rows)
    earlier = rows.still_open("diff_replay", entry, {follow_up["row"]} if follow_up else set())
    return {
        "verdict": verdict,
        "candidate": verdict in CANDIDATE_VERDICTS or bool(earlier),
        "earlier": earlier,
        "unclear": verdict == "inconclusive",
        "guidance": diff_replay.GUIDANCE.get(verdict, ""),
        "warning": str(entry.get("warning") or ""),
        "anonymous": [r for r in results if r["identity"] == ANONYMOUS],
        "others": [r for r in results if r["identity"] != ANONYMOUS],
        "follow_up": follow_up,
    }


def _result(raw: Any) -> dict[str, Any]:
    result = as_mapping(raw) or {}
    return {
        "identity": str(result["identity"]),
        "access": str(result["access"]),
        "status": result.get("status"),
        "reason": str(result.get("reason") or ""),
        "replay": str(result.get("replay_request_id") or ""),
    }


def _anomaly(entry: dict[str, Any], rows: _Rows) -> dict[str, Any]:
    anomalies: list[dict[str, Any]] = []
    for raw in as_list(entry.get("anomalies")):
        anomaly = as_mapping(raw) or {}
        signals = [as_mapping(signal) or {} for signal in as_list(anomaly.get("signals"))]
        anomalies.append(
            {
                "point": str(anomaly["point"]),
                "mutation": str(anomaly["mutation"]),
                "status": anomaly.get("status"),
                "confirmed": anomaly.get("confirmed") is True,
                "high": anomaly.get("tier") == "high",
                "replay": str(anomaly.get("replay_request_id") or ""),
                "signals": [
                    {
                        "signal": str(signal["signal"]),
                        "detail": str(signal.get("detail") or ""),
                        "guidance": probe_anomalies.GUIDANCE.get(str(signal["signal"]), ""),
                        "follow_up": _follow_up(
                            probe_anomalies.coverage_key(entry, anomaly, str(signal["signal"])),
                            entry,
                            rows,
                        ),
                    }
                    for signal in signals
                ],
            }
        )
    shown = {
        signal["follow_up"]["row"]
        for anomaly in anomalies
        for signal in anomaly["signals"]
        if signal["follow_up"]
    }
    earlier = rows.still_open("probe_anomalies", entry, shown)
    untested = [str(point) for point in as_list(entry.get("points_untested"))]
    return {
        "anomalies": anomalies,
        "candidate": any(anomaly["confirmed"] for anomaly in anomalies) or bool(earlier),
        "earlier": earlier,
        "aborted": str(entry.get("aborted") or ""),
        "untested": untested,
        "unclear": bool(untested or entry.get("aborted")),
        "tried": entry.get("mutations_tried"),
        "total": entry.get("anomalies_total"),
    }


def _row_key(surface: str, risk_area: str) -> tuple[str, str]:
    return surface.strip().lower(), risk_area.strip().lower()


def _follow_up(
    key: tuple[str, str] | None, entry: dict[str, Any], rows: _Rows
) -> dict[str, Any] | None:
    """What became of the coverage row, or None when the lead has none."""
    row = rows.by_key.get(_row_key(*key)) if key is not None else None
    if row is None:
        return None
    follow_up = _row(row, entry)
    if follow_up["evidence"].endswith(_OPENED_BY_TOOL):
        follow_up["evidence"] = ""  # only repeats what the lead itself shows
    return follow_up


def _row(row: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any]:
    outcome = str(row.get("outcome") or "")
    state = "open" if outcome == "needs_follow_up" else "closed"
    # A repeated test does not reopen a closed row, so the old conclusion may no longer hold.
    decided_at = str(row.get("updated_at") or row.get("created_at") or "")
    if state == "closed" and str(entry.get("tested_at") or "") > decided_at:
        state = "tested_again"
    return {
        "row": str(row["entry_id"]),
        "surface": str(row.get("surface") or ""),
        "state": state,
        "outcome": outcome,
        "evidence": str(row.get("evidence") or ""),
    }


def without_secrets(data: dict[str, Any]) -> dict[str, Any]:
    shown: dict[str, Any] = _mask(redact_data_for_report(data))
    return shown


def _hide_secret(match: re.Match[str]) -> str:
    mark, name, _ = match.groups()
    plain = unquote(name)
    parts = {part.lower() for part in _NAME_PART_RE.split(plain)}
    if parts & _SECRET_PARTS or _SECRET_RE.search(plain):
        return f"{mark}{name}=***"
    return match.group()


def _mask(data: Any) -> Any:
    """Hide credentials in query strings, which only their name gives away."""
    if isinstance(data, str):
        return _QUERY_VALUE_RE.sub(_hide_secret, data)
    if (mapping := as_mapping(data)) is not None:
        return {key: _mask(value) for key, value in mapping.items()}
    if items := as_list(data):
        return [_mask(value) for value in items]
    return data
