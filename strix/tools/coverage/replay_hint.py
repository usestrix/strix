"""One reminder, when an agent closes a row as safe, of what it may have left untested.

Either a replay tool that fits the row, with requests already captured for that
surface, or the question whether the write under test should have been allowed.
It never blocks or changes the row, and any problem means no hint. A tool is
named once per agent, a write asked about once per agent and surface.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
from typing import TYPE_CHECKING, Any, NamedTuple, cast
from urllib.parse import urlsplit

from strix.core.replay import CapturedRequest
from strix.tools.diff_replay.engine import (
    OPEN_WITHOUT_A_SECOND_USER,
    credential_headers,
    names_an_object,
    only_anonymous,
)
from strix.tools.diff_replay.tools import get_authz_matrix
from strix.tools.probe_anomalies.tools import get_anomalies
from strix.tools.proxy import caido_api
from strix.tools.proxy import tools as proxy_tools


if TYPE_CHECKING:
    from agents import RunContextWrapper
    from caido_sdk_client import Client


logger = logging.getLogger(__name__)

_CLOSED_AS_SAFE = frozenset({"no_issue_found", "ruled_out"})
_AUTHORIZATION = re.compile(
    r"\b(?:idor|bola|bfla|authori[sz]ation|access control|privilege|tenant)", re.I
)
_INJECTION = re.compile(r"(?<!prompt )\binjection|\bsqli\b|\bssti\b", re.I)
# Tests that leave their payload in the target, so a write there succeeded.
_STORED = re.compile(
    r"\b(?:(?:stored|persistent)[ -](?:dom[ -])?"
    r"(?:xss|html|cross|sqli|ssti|\w+ injection|injection)"
    r"|xss\W+(?:stored|persistent)|blind xss|second[ -]order)",
    re.I,
)
_WRITES = re.compile(r"\b(?:POST|PUT|PATCH|DELETE)\b")
# A path after a host, or one that starts a word: "email/password" names none.
_SURFACE = re.compile(
    r"(?:https?://([A-Za-z0-9.-]+)(?::\d+)?|(?<![\w.~/-]))(/[A-Za-z0-9/_.~{}<>:*-]*)"
)
# A path segment that stands for any value: {id}, :id, <id>, *, or an id such as 42.
_VARIABLE_SEGMENT = re.compile(r"[{}<>*]|^:|^(?!v\d+$).*\d")
_SESSION_COOKIE = re.compile(r"sess|sid\b|auth|token|jwt|login|user", re.I)
_CSRF = re.compile(r"csrf|xsrf", re.I)
_PER_LOGIN_CLAIMS = frozenset({"iat", "exp", "nbf", "jti", "auth_time", "sid", "nonce"})
_ROWS = 50
# Not the SDK's listing: that one only works with every response body included.
_REQUESTS_QUERY = """
query ReplayHintRequests($first: Int, $filter: HTTPQLInput) {
  requests(first: $first, filter: $filter, order: {by: CREATED_AT, ordering: DESC}) {
    edges { node { id host port isTls raw } }
  }
}
"""
_WAIT_SECONDS = 8.0

_hinted: set[tuple[str, str]] = set()
_running: set[asyncio.Task[str | None]] = set()


def _written_paths(surface: str) -> frozenset[str]:
    """The paths a row that names a write is about, ids replaced by ``*``."""
    if not _WRITES.search(surface):
        return frozenset()
    return frozenset(
        "/".join("*" if _VARIABLE_SEGMENT.search(part) else part for part in path.split("/"))
        .rstrip("/")
        .lower()
        for _host, path in _SURFACE.findall(surface)
    )


def write_hint(
    agent_id: str, *, surface: str, risk_area: str, outcome: str, rows: list[dict[str, Any]]
) -> str | None:
    """Ask whether a write that carried another test's payload was allowed at all."""
    if outcome not in _CLOSED_AS_SAFE or not _STORED.search(risk_area):
        return None
    paths = _written_paths(surface)
    for row in rows:
        if _AUTHORIZATION.search(str(row.get("risk_area", ""))):
            paths -= _written_paths(str(row.get("surface", "")))
    asked = {(agent_id, path) for path in paths}
    if asked <= _hinted:
        return None
    _hinted.update(asked)
    return (
        "Did a write here succeed? If this role should not be allowed to make it, or it changed "
        "another user's object or acted under another user's name, that is a flaw of its own: "
        "record it as a separate authorization row and verify it. Otherwise ignore this."
    )


class _Surface(NamedTuple):
    host: str | None
    prefix: str  # the fixed start of the path, for Caido's own filter
    path: re.Pattern[str]


def _parse_surface(surface: str) -> _Surface | None:
    """The host and path a row names; None when it names no path, or only writes."""
    match = _SURFACE.search(surface)
    if match is None or (_WRITES.search(surface) and not re.search(r"\bGET\b", surface)):
        return None
    segments = [segment for segment in match[2].split("/") if segment]
    fixed: list[str] = []
    for segment in segments:
        if _VARIABLE_SEGMENT.search(segment):
            break
        fixed.append(segment)
    if not fixed:
        return None
    pattern = "".join(
        "/[^/]+" if _VARIABLE_SEGMENT.search(segment) else "/" + re.escape(segment)
        for segment in segments
    )
    return _Surface(match[1], "/" + "/".join(fixed), re.compile(pattern + r"/?$"))


class _Row(NamedTuple):
    host: str
    port: int
    request: CapturedRequest

    @property
    def origin(self) -> tuple[str, int]:
        return self.host, self.port

    @property
    def path(self) -> str:
        return urlsplit(self.request.url).path

    @property
    def identity(self) -> frozenset[str]:
        """What tells one user's requests from another's.

        CSRF tokens and tracking cookies change within one session, and a JWT
        changes with every login, so those parts are left out.
        """
        values: set[str] = set()
        for name, value in credential_headers(self.request.headers).items():
            if _CSRF.search(name):
                continue
            if name.lower() != "cookie":
                values.add(_principal(value))
                continue
            for cookie in value.split(";"):
                key, _, content = cookie.strip().partition("=")
                if content and _SESSION_COOKIE.search(key) and not _CSRF.search(key):
                    values.add(_principal(content))
        return frozenset(values)


def _principal(credential: str) -> str:
    """A JWT without its per-login claims, or the credential itself."""
    parts = credential.rsplit(maxsplit=1)[-1].split(".") if credential.strip() else []
    if len(parts) != 3:
        return credential
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except ValueError:
        return credential
    if not isinstance(claims, dict):
        return credential
    kept = {k: v for k, v in cast("dict[str, Any]", claims).items() if k not in _PER_LOGIN_CLAIMS}
    return json.dumps(kept, sort_keys=True) if kept else credential


async def replay_hint(
    ctx: RunContextWrapper[Any], *, surface: str, risk_area: str, outcome: str
) -> str | None:
    """A sentence naming the tool and the request ids to pass, or None."""
    if outcome not in _CLOSED_AS_SAFE:
        return None
    if _AUTHORIZATION.search(risk_area):
        tool = "diff_replay"
    elif _INJECTION.search(risk_area):
        tool = "probe_anomalies"
    else:
        return None
    target = _parse_surface(surface)
    raw_context: object = ctx.context
    inner = cast("dict[str, Any]", raw_context) if isinstance(raw_context, dict) else {}
    agent_id = str(inner.get("agent_id") or "")
    agent = getattr(ctx, "agent", None)
    offered = {str(item.name) for item in agent.tools} if agent is not None else set[str]()
    # One lookup at a time: when Caido hangs, further ones would only queue behind it.
    if target is None or tool not in offered or (agent_id, tool) in _hinted or _running:
        return None

    # The lookup is left to finish when it is too slow: a Caido call cut off halfway
    # can break the client that all agents share.
    task = asyncio.create_task(_find(ctx, tool, target))
    _running.add(task)
    task.add_done_callback(_running.discard)
    done, _ = await asyncio.wait({task}, timeout=_WAIT_SECONDS)
    if not done:
        logger.warning("No replay hint: Caido took longer than %.0fs", _WAIT_SECONDS)
        return None
    hint = task.result()
    if hint is not None:
        _hinted.add((agent_id, tool))
    return hint


async def _find(ctx: RunContextWrapper[Any], tool: str, target: _Surface) -> str | None:
    try:
        client = await proxy_tools.ctx_client(ctx)
        if client is None:
            return None
        on_host = f' AND req.host.eq:"{target.host}"' if target.host else ""
        found = await _successful_gets(client, f'req.path.cont:"{target.prefix}"{on_host}')
        rows = [row for row in found if target.path.search(row.path)]
        # Without a host in the row, requests to several servers leave open which is meant.
        if len({row.origin for row in rows}) != 1:
            return None
        if tool == "probe_anomalies":
            return _probe_hint(rows)
        return await _authorization_hint(client, rows)
    except Exception:  # noqa: BLE001
        logger.warning("No replay hint: the captured requests could not be read", exc_info=True)
        return None


async def _successful_gets(client: Client, condition: str) -> list[_Row]:
    code = f'req.method.eq:"GET" AND resp.code.gte:200 AND resp.code.lt:300 AND {condition}'
    data = await proxy_tools.call_caido(
        client,
        lambda connected: connected.graphql.query(
            _REQUESTS_QUERY, variables={"first": _ROWS, "filter": {"code": code}}
        ),
    )
    rows: list[_Row] = []
    for edge in data["requests"]["edges"]:
        node: dict[str, Any] = edge["node"]
        raw = base64.b64decode(node["raw"]).decode("utf-8", errors="replace")
        parts = caido_api.parse_raw_request(raw)
        host, port = str(node["host"]), int(node["port"])
        url = f"{'https' if node['isTls'] else 'http'}://{host}:{port}{parts['url_path']}"
        captured = CapturedRequest(
            str(node["id"]), parts["method"], url, parts["headers"], parts["body"]
        )
        rows.append(_Row(host, port, captured))
    return rows


def _tested_paths(results: list[dict[str, Any]]) -> set[str]:
    return {urlsplit(str(entry.get("url") or "")).path for entry in results}


async def _authorization_hint(client: Client, rows: list[_Row]) -> str | None:
    # Refusing a visitor without a login says nothing about the next user.
    tested = _tested_paths(
        [
            entry
            for entry in get_authz_matrix()
            if entry.get("verdict") not in OPEN_WITHOUT_A_SECOND_USER
            or not only_anonymous(entry.get("results") or [])
        ]
    )
    if any(row.path in tested for row in rows):
        return None
    owner = next((row for row in rows if row.identity and names_an_object(row.request)), None)
    if owner is None:
        return None
    # The other user need not have opened this object: any of their requests to the same
    # server will do. Never one to another server, whose credentials must not end up here.
    everywhere = await _successful_gets(client, f'req.host.eq:"{owner.host}"')
    other = next(
        (
            row
            for row in everywhere
            if row.origin == owner.origin and row.identity and row.identity != owner.identity
        ),
        None,
    )
    if other is None:
        return None
    return (
        "diff_replay has not compared two users on this surface. "
        f"Request {owner.request.id} reads an object here and request {other.request.id} "
        "carries different credentials. Unless both are sessions of one account, "
        f"diff_replay(request_ids=['{owner.request.id}'], "
        f"identities=['{other.request.id}', 'anonymous']) compares what each one receives. "
        "If it finds a leak, move this row with update_coverage."
    )


def _probe_hint(rows: list[_Row]) -> str | None:
    tested = _tested_paths(get_anomalies())
    if any(row.path in tested for row in rows):
        return None
    row = next((row for row in rows if urlsplit(row.request.url).query), None)
    if row is None:
        return None
    return (
        "probe_anomalies has not run on this surface. "
        f"probe_anomalies(request_id='{row.request.id}') tries fixed mutations on its "
        "parameters. If it confirms an anomaly, move this row with update_coverage."
    )
