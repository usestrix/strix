# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""The agents' proxy tools: @function_tool wrappers around the scan's ``ProxyBackend``."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import re
from dataclasses import is_dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from agents import FunctionTool, RunContextWrapper, function_tool
from agents.tool import default_tool_timeout_error_message

from strix.core.action_approvals import check_action
from strix.core.scope_policy import connection_refusal
from strix.core.secrets_vault import PLACEHOLDER_RE, get_vault
from strix.core.traffic import block_codes, detect_waf, is_block_page, retry_after, tally, verdict
from strix.tools.nullish import clean_optional
from strix.tools.proxy.backend import ProxyError
from strix.tools.proxy.message import (
    RequestText,
    modified,
    parse_request,
    printable,
    response_summary,
)


logger = logging.getLogger(__name__)


if TYPE_CHECKING:
    from agents.tool_context import ToolContext

    from strix.tools.proxy.backend import (
        Exchange,
        HistoryRow,
        ProxyBackend,
        ReplayOutcome,
        RequestPart,
        SitemapDepth,
        SortBy,
        SortOrder,
        Target,
    )
else:
    from strix.tools.proxy.backend import (
        RequestPart,
        SitemapDepth,
        SortBy,
        SortOrder,
    )


ScopeAction = Literal["get", "list", "create", "update", "delete"]


def _secrets(value: str) -> set[str]:
    """The secrets in a credential header: each cookie value, the token after a scheme."""
    parts = (part.strip().split("=", 1)[-1].split()[-1:] for part in value.split(";"))
    return {part[0].strip('"') for part in parts if part and len(part[0]) >= 8}


def _carried_credentials(captured: RequestText, sent: RequestText) -> list[str]:
    """The captured credential headers of which a secret is anywhere in ``sent``."""
    text = sent.encode().decode("utf-8", "surrogateescape")
    return [
        name
        for name, value in captured.headers.items()
        if _CREDENTIAL_HEADER_RE.search(name) and any(secret in text for secret in _secrets(value))
    ]


# The check and the approver get the body whole up to this size. A longer one is cut,
# marked, and treated as unchecked: blocked, or shown to a person who can only deny it.
_CHECKED_BODY_CHARS = 64 * 1024
_CREDENTIAL_HEADER_RE = re.compile(r"authorization|cookie|token|api[-_]?key|secret|session", re.I)


async def _ctx_client(ctx: RunContextWrapper) -> ProxyBackend | None:
    inner: dict[str, Any] = ctx.context if isinstance(ctx.context, dict) else {}
    client: ProxyBackend | None = inner.get("proxy")
    return client


async def existing_request_ids(
    ctx: RunContextWrapper,
    request_ids: list[str],
) -> set[str]:
    """Return request IDs that exist in the history of this scan."""
    if not request_ids:
        return set()

    client = await _ctx_client(ctx)
    if client is None:
        raise RuntimeError("The proxy is not available")

    return await client.existing_ids(request_ids)


def _to_tool_json(value: Any) -> Any:
    """Recursively convert dataclasses to tool JSON values."""
    if value is None or isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return value.hex()
    if isinstance(value, datetime):
        return value.isoformat()
    if is_dataclass(value) and not isinstance(value, type):
        return {k: _to_tool_json(v) for k, v in dataclasses.asdict(value).items()}
    if isinstance(value, dict):
        return {str(k): _to_tool_json(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set):
        return [_to_tool_json(v) for v in value]
    return str(value)


def _no_client() -> str:
    return json.dumps(
        {"success": False, "error": "The proxy is not available in this scan"},
        ensure_ascii=False,
        default=str,
    )


def _err(name: str, exc: Exception) -> str:
    # What the proxy refuses (bad filters, slow searches) is no bug of ours.
    if isinstance(exc, ProxyError):
        logger.warning("%s failed", name, exc_info=True)
    else:
        logger.exception("%s failed", name)
    return json.dumps(
        {"success": False, "error": f"{name} failed: {exc}"},
        ensure_ascii=False,
        default=str,
    )


# Public names for other tool packages that use the proxy (e.g. ``diff_replay``).
ctx_client = _ctx_client
no_client_error = _no_client
tool_error = _err


def _history_entry(row: HistoryRow) -> dict[str, Any]:
    response = row.response
    shown: dict[str, Any] | None = None
    if response is not None:
        shown = {
            "id": response.id,
            "status_code": response.status_code,
            "length": response.length,
            "created_at": response.created_at.isoformat(),
        }
        # Only when measured, so the model does not read an empty field on every entry.
        if response.roundtrip_ms is not None:
            shown["roundtrip_ms"] = response.roundtrip_ms
    request = row.request
    return {
        "cursor": row.cursor,
        "request": {
            "id": request.id,
            "host": request.host,
            "port": request.port,
            "method": request.method,
            "path": request.path,
            "query": request.query,
            "is_tls": request.is_tls,
            "created_at": request.created_at.isoformat(),
        },
        "response": shown,
    }


@function_tool(timeout=120)
async def list_requests(
    ctx: RunContextWrapper,
    search: str | None = None,
    first: int = 50,
    after: str | None = None,
    sort_by: SortBy = "timestamp",
    sort_order: SortOrder = "desc",
    scope_id: str | None = None,
) -> str:
    r"""List the scan's recorded HTTP requests and WebSocket messages, newest first.

    ``search`` is a list of terms ``field``, operator, value without spaces inside a
    term, for example ``host=shop.test status>=400 -ext=js``. Terms next to each
    other must all match. ``OR``, parentheses, and ``-`` or ``NOT`` in front of a term
    work as well: ``(path:admin OR request:"api key") -status=404``.

    Fields:

    - ``host``, ``method``, ``ext`` (without the dot): text, case does not matter.
    - ``path`` (without the query), ``query``: text. ``=`` is exact, with case.
    - ``request``, ``response``: the whole message, head and body. Only ``:`` and ``~``.
    - ``id``, ``port``, ``status``, ``size`` (bytes of the response), ``duration``
      (milliseconds until the response began): whole numbers.
    - ``time``: ``time>=-30m`` (also s, h, d, w back from now) or ``time>=2026-01-31T14:00:00Z``.
    - ``scheme`` (http, https), ``source`` (proxy, replay), ``protocol`` (http1, http2,
      websocket; each WebSocket message is an entry of its own).

    Operators:

    - ``:`` contains (case does not matter), ``=`` is, ``!=`` is not, ``~`` matches a
      regular expression: ``path~^/api/v[0-9]+/``.
    - ``>`` ``>=`` ``<`` ``<=`` for numbers and time.
    - ``field:*`` finds entries that have the field at all; ``-status:*`` finds requests
      that got no answer.
    - A term without a field searches requests and responses: ``"internal server error"``.

    Put a value with spaces, parentheses or quotes into double quotes. A filter that
    cannot be read gives an error that says how to write it. Searching in ``request`` and
    ``response`` reads every body: add ``host=`` or ``time>=`` in a long scan.

    The answer has ``total_matches`` (null when counting takes too long). Pass
    ``page_info.end_cursor`` as ``after`` to get the next page.

    Args:
        search: Which requests to list (optional).
        first: Number of entries to return (default 50, at most 1000).
        after: Cursor from a previous response's ``page_info.end_cursor``.
        sort_by: One of ``timestamp`` / ``host`` / ``method`` / ``path``
            / ``status_code`` / ``response_time`` / ``response_size``
            / ``source``.
        sort_order: ``asc`` or ``desc``.
        scope_id: Restrict to a named filter (managed via ``scope_rules``).
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    search = clean_optional(search)
    after = clean_optional(after)
    scope_id = clean_optional(scope_id)

    try:
        page = await client.list_requests(
            filter_=search,
            first=first,
            after=after,
            sort_by=sort_by,
            sort_order=sort_order,
            scope_id=scope_id,
        )
        return json.dumps(
            {
                "success": True,
                "total_matches": page.total,
                "entries": [_history_entry(row) for row in page.rows],
                "page_info": {
                    "has_next_page": page.has_next,
                    "has_previous_page": page.has_previous,
                    "start_cursor": page.start_cursor,
                    "end_cursor": page.end_cursor,
                },
            },
            ensure_ascii=False,
            default=str,
        )
    except Exception as exc:  # noqa: BLE001
        return _err("list_requests", exc)


def _refuse_unknown_arguments(tool: FunctionTool) -> None:
    """An argument of an older version would be dropped: a filter that filters nothing."""
    invoke_tool, known = tool.on_invoke_tool, tool.params_json_schema["properties"]

    async def invoke(ctx: ToolContext[Any], raw_input: str) -> Any:
        try:
            given = json.loads(raw_input or "{}")
        except ValueError:
            given = {}
        unknown = [name for name in given if name not in known] if isinstance(given, dict) else []
        if unknown:
            message = f"no argument {unknown[0]!r}. There are: {', '.join(known)}"
            return _err(tool.name, ProxyError(message))
        return await invoke_tool(ctx, raw_input)

    tool.on_invoke_tool = invoke


_refuse_unknown_arguments(list_requests)


@function_tool(timeout=60)
async def view_request(
    ctx: RunContextWrapper,
    request_id: str,
    part: RequestPart = "request",
    search_pattern: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> str:
    """View a captured request or its response, optionally regex-searched.

    Two modes:

    - **With** ``search_pattern`` (compact regex hits) — returns up to 20
      matches with ``before`` / ``after`` context and position. Useful
      for hunting reflected input, leaked URLs, hidden parameters.
    - **Without** ``search_pattern`` (full content with line pagination)
      — returns the page of raw content plus ``has_more`` flag.

    Common search patterns:

    - API endpoints: ``/api/[a-zA-Z0-9._/-]+``
    - URLs: ``https?://[^\\s<>"']+``
    - Query parameters: ``[?&][a-zA-Z0-9_]+=([^&\\s<>"']+)``
    - Specific input reflection: search for the value you submitted.

    The request is what was sent, byte for byte. The response body is shown without
    compression. ``note`` says what is odd, for example that a body was cut at 1 MiB.

    Args:
        request_id: Request ID from ``list_requests``.
        part: ``"request"`` or ``"response"``.
        search_pattern: Optional regex; switches the response shape to
            compact hits.
        page: 1-indexed page number (only when no ``search_pattern``).
        page_size: Lines per page.
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    try:
        result = await client.get_exchange(request_id)
        if result is None:
            return json.dumps(
                {"success": False, "error": f"Request {request_id} not found"},
                ensure_ascii=False,
                default=str,
            )

        raw_bytes = result.request_raw if part == "request" else result.response_raw
        if raw_bytes is None:
            return json.dumps(
                {
                    "success": False,
                    "error": f"No {part} for {request_id}: {result.note or 'none came'}",
                },
                ensure_ascii=False,
                default=str,
            )
        # Masked before it is cut: half of a stored secret would not be recognized later.
        content = get_vault().mask(raw_bytes.decode("utf-8", errors="replace"))
        shown = (
            _format_search_hits(content, search_pattern)
            if search_pattern
            else _format_text_page(content, page=page, page_size=page_size)
        )
        if result.note:
            shown["note"] = result.note
        return json.dumps(shown, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001
        return _err("view_request", exc)


def _format_search_hits(content: str, pattern: str) -> dict[str, Any]:
    try:
        regex = re.compile(pattern)
    except re.error as exc:
        return {"success": False, "error": f"Invalid regex: {exc}"}

    hits = []
    for match in regex.finditer(content):
        start, end = match.span()
        before = content[max(0, start - 40) : start]
        after = content[end : end + 40]
        hits.append(
            {
                "match": match.group(0),
                "position": start,
                "before": before,
                "after": after,
            },
        )
        if len(hits) >= 20:
            break

    return {"success": True, "hits": hits, "total_hits": len(hits)}


def _format_text_page(content: str, *, page: int, page_size: int) -> dict[str, Any]:
    lines = content.splitlines()
    start = max(0, (page - 1) * page_size)
    end = start + page_size
    return {
        "success": True,
        "content": "\n".join(lines[start:end]),
        "page": page,
        "page_size": page_size,
        "total_lines": len(lines),
        "has_more": end < len(lines),
    }


@function_tool(strict_mode=False)
async def repeat_request(
    ctx: RunContextWrapper,
    request_id: str,
    modifications: dict[str, Any] | None = None,
) -> str:
    """Repeat a captured request, optionally patching individual fields.

    The standard pentesting workflow with this tool:

    1. ``agent-browser`` (via ``exec_command``) or live target traffic
       → request gets captured by the proxy.
    2. ``list_requests`` → find the request ID you want to manipulate.
    3. ``repeat_request`` → send a modified version (auth-bypass test,
       payload injection, parameter tampering).

    Mirrors the manual "browse → capture → modify → test" flow used in
    real pentesting. Everything you do not name in ``modifications`` is sent byte for
    byte as it was captured, odd headers and encodings included. A new body gets a
    matching ``Content-Length``, unless you set ``Content-Length`` or
    ``Transfer-Encoding`` yourself in ``headers``, for example to test for request
    smuggling. A new host in ``url`` also sets ``Host``, unless you give one.

    Args:
        request_id: ID of the original request (from ``list_requests``).
        modifications: Patch dict. Recognized keys:

            - ``url`` — replace the URL.
            - ``params`` — dict of query-string keys to add/update.
            - ``headers`` — dict of headers to add/update.
            - ``body`` — replace the body string entirely.
            - ``cookies`` — dict of cookies to add/update.

    Returns the response plus ``request_id``: the replayed request's own id in
    proxy history, which ``view_request`` and ``repeat_request`` accept like
    any captured request (for example to repeat a modified request again). ``note``
    names further exchanges on the connection, such as an answer nobody asked for.
    """
    mods = modifications or {}

    def _prepare(result: Exchange | None) -> tuple[Target, bytes, dict[str, Any]] | None:
        if result is None or result.request_raw is None:
            return None
        original = result.request
        if problem := result.why_not_repeatable(new_body="body" in mods):
            raise ProxyError(problem)
        draft = modified(original, result.request_raw, mods, placeholders=PLACEHOLDER_RE)
        # The action check below judges the request as the agent wrote it, with
        # placeholders; only the bytes sent carry the stored values.
        filled = draft.filled(
            *get_vault().substitute_request(draft.url, draft.request.headers, draft.request.body)
        )
        body = printable(draft.request.body)
        arguments: dict[str, Any] = {
            "method": draft.request.method.upper(),
            "url": printable(draft.url),
            "header_names": list(map(printable, draft.request.headers)),
            "body": body[:_CHECKED_BODY_CHARS],
            "body_truncated": len(body) > _CHECKED_BODY_CHARS,
        }
        # Header values stay out of the check, so it is told when the captured
        # request's own credentials would go to a host they were not captured from.
        named = [v for k, v in draft.request.headers.items() if k.lower() == "host"]
        if any(v.lower() != urlsplit(draft.url).netloc.lower() for v in named):
            arguments["host_header"] = printable(named[-1])
        carried = _carried_credentials(parse_request(result.request_raw), draft.request)
        captured_host, sent_to = original.host.lower(), filled.target.host.lower()
        if carried and captured_host and sent_to != captured_host:
            arguments["captured_credentials_sent_to_another_host"] = {
                "headers": carried,
                "captured_from": captured_host,
                "sent_to": sent_to,
            }
        return filled.target, filled.request.encode(), arguments

    try:
        started = asyncio.get_running_loop().time()
        async with asyncio.timeout(120):
            client = await _ctx_client(ctx)
            if client is None:
                return _no_client()
            prepared = _prepare(await client.get_exchange(request_id))
        remaining = max(0, 120 - (asyncio.get_running_loop().time() - started))
        if prepared is None:
            return json.dumps(
                {"success": False, "error": f"Request {request_id} not found"},
                ensure_ascii=False,
                default=str,
            )
        target, raw, arguments = prepared
        refused = connection_refusal(target.host, target.port)
        if refused:
            return json.dumps({"success": False, "error": f"Not sent: {refused}"})
        blocked = await check_action(ctx, "repeat_request", arguments)
        if blocked is not None:
            return blocked
        async with asyncio.timeout(remaining):
            replay = await client.replay(raw, target)
        return _format_replay_tool_result(replay)
    except TimeoutError:
        return default_tool_timeout_error_message(tool_name="repeat_request", timeout_seconds=120)
    except Exception as exc:  # noqa: BLE001
        return _err("repeat_request", exc)


def _format_replay_tool_result(replay: ReplayOutcome) -> str:
    payload: dict[str, Any] = {
        "success": replay.ok,
        "status": "DONE" if replay.ok else "ERROR",
        "elapsed_ms": replay.elapsed_ms,
        "response": response_summary(replay.response_raw, mask=get_vault().mask),
    }
    if replay.request_id:
        payload["request_id"] = replay.request_id
    if replay.error:
        payload["error"] = replay.error
    if replay.note:
        payload["note"] = replay.note
    return json.dumps(payload, ensure_ascii=False, default=str)


_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_STATE_ORDER = {"waf_blocking": 0, "rate_limited": 1, "degraded": 2, "blocking": 3}
_WAF_SAMPLES_PER_HOST = 3


@function_tool(timeout=120)
async def target_health(
    ctx: RunContextWrapper,
    host: str | None = None,
    window: int = 200,
) -> str:
    """Check whether targets are rate limiting, failing under load, or behind a WAF.

    Reads the newest ``window`` proxied responses (per ``host`` if given),
    counts 429 / 502-504 / 403 / 406 per host, inspects a few blocked responses
    for WAF signatures (Cloudflare, Akamai, AWS WAF, Imperva, F5, Sucuri,
    Azure, ModSecurity) and ``Retry-After``, and says what to do. Back-off
    advice stays within the scan's ``--rate-limit``.

    Call it after a burst of fuzzing or scanning, whenever responses start
    to look uniform (same 403 page, empty 503s, timeouts), and before you
    record a "no issue found" for a surface you tested with many requests.
    States: ``ok``, ``rate_limited``, ``degraded`` (5xx under load),
    ``blocking``, ``waf_present``, ``waf_blocking``. For anything but ``ok``
    follow the advice: back off, re-run blocked requests, and do not treat a
    blocked payload as proof of safety.

    Args:
        host: Only this host (exact hostname, no scheme or port). All hosts
            when omitted.
        window: How many of the newest responses to analyze (20-1000).
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()
    host = clean_optional(host)
    if host is not None and not _HOST_RE.match(host):
        return json.dumps(
            {"success": False, "error": "host must be a bare hostname such as app.example.com"}
        )
    size = max(20, min(int(window), 1000))
    try:
        # WebSocket messages are no answers: they would hide the blocked ones.
        answers = "-method=WEBSOCKET" + (f" host={host}" if host else "")
        page = await client.list_requests(filter_=answers, first=size)
        entries: list[dict[str, Any]] = [
            {
                "id": row.request.id,
                "host": row.request.host,
                "status_code": row.response.status_code if row.response is not None else None,
            }
            for row in page.rows
        ]
        hosts = tally(entries)
        blocked = block_codes()
        for health in hosts.values():
            samples = [
                str(entry["id"])
                for entry in entries
                if entry["host"] == health.host and entry["status_code"] in blocked
            ][:_WAF_SAMPLES_PER_HOST]
            for request_id in samples:
                result = await client.get_exchange(request_id)
                raw_bytes = result.response_raw if result is not None else None
                if not raw_bytes:
                    continue
                raw = raw_bytes.decode("utf-8", errors="replace")
                vendor = detect_waf(raw)
                if vendor and vendor not in health.waf:
                    health.waf.append(vendor)
                health.block_pages += is_block_page(raw, 403)
                if not health.retry_after:
                    health.retry_after = retry_after(raw)
        verdicts = sorted(
            (verdict(health) for health in hosts.values()),
            key=lambda item: (_STATE_ORDER.get(item["state"], 9), -item["responses"]),
        )
        return json.dumps(
            {"success": True, "responses_analyzed": len(entries), "hosts": verdicts},
            ensure_ascii=False,
            default=str,
        )
    except Exception as exc:  # noqa: BLE001
        return _err("target_health", exc)


@function_tool(timeout=60)
async def list_sitemap(
    ctx: RunContextWrapper,
    scope_id: str | None = None,
    parent_id: str | None = None,
    depth: SitemapDepth = "DIRECT",
    page: int = 1,
) -> str:
    """Browse the recorded traffic as a tree: hosts, folders and endpoints.

    Use this to understand the discovered attack surface, locate promising
    folders, and pick endpoints worth deeper testing.

    - Without ``parent_id`` it lists the hosts, each with its number of endpoints.
    - Pass the ``id`` of a host or folder as ``parent_id`` to see what is in it.
      ``depth="ALL"`` lists every endpoint below it.
    - An endpoint is a method and a path, with the ``status_codes`` it gave and
      ``last_request_id`` for ``view_request`` and ``repeat_request``.
    - Paths that only ever answered 404 or nothing are left out and counted in
      ``hidden_without_content``.

    Ids are readable, ``https://shop.test:443/api/`` for a folder and
    ``GET https://shop.test:443/api/orders`` for an endpoint. ``view_sitemap_entry``
    shows one with its parameters.

    Args:
        scope_id: Only traffic of this named filter (``scope_rules``).
        parent_id: Host or folder to look into; omit for the hosts.
        depth: ``"DIRECT"`` (immediate children) or ``"ALL"`` (all endpoints
            below). Only meaningful with ``parent_id``.
        page: 1-indexed page (30 entries per page).
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()
    scope_id = clean_optional(scope_id)
    parent_id = clean_optional(parent_id)
    try:
        payload = await client.sitemap(
            scope_id=scope_id, parent_id=parent_id, depth=depth, page=page
        )
        return json.dumps(payload, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001
        return _err("list_sitemap", exc)


@function_tool(timeout=60)
async def view_sitemap_entry(
    ctx: RunContextWrapper,
    entry_id: str,
) -> str:
    """Get one sitemap entry with its 30 newest requests.

    For an endpoint, ``parameters`` names the inputs seen so far in the query and
    in the body (form, JSON and multipart): the list to test one by one.

    Args:
        entry_id: ID from ``list_sitemap``, or written like one.
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()
    try:
        payload = await client.sitemap_entry(entry_id)
        return json.dumps(payload, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001
        return _err("view_sitemap_entry", exc)


@function_tool(timeout=60)
async def scope_rules(
    ctx: RunContextWrapper,
    action: ScopeAction,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
    scope_id: str | None = None,
    scope_name: str | None = None,
) -> str:
    """Manage named filters for the recorded traffic (allow/deny patterns).

    They only change what ``list_requests`` and ``list_sitemap`` show, never what
    a scan may attack. Use them to focus on a target or to hide noisy assets
    (CDNs, static files).

    Pattern semantics:

    - Glob wildcards: ``*`` (any), ``?`` (single), ``[abc]`` (one of),
      ``[a-z]`` (range), ``[^abc]`` (none of).
    - A pattern with a slash is compared with host and path
      (``shop.test/api/*``), any other with the host. The denylist also
      compares the file name, so ``*.gif`` hides images.
    - **Empty allowlist = allow all.**
    - **Denylist always overrides allowlist.**

    Common denylist for noisy static assets:
    ``["*.gif", "*.jpg", "*.png", "*.css", "*.js", "*.ico", "*.svg",
    "*woff*", "*.ttf"]``.

    Each has a unique id usable as ``scope_id`` in ``list_requests`` and
    ``list_sitemap``.

    Args:
        action:

            - ``list`` — return all scopes.
            - ``get`` — single scope by ``scope_id``.
            - ``create`` — needs ``scope_name``, optionally
              ``allowlist`` / ``denylist``.
            - ``update`` — needs ``scope_id`` + ``scope_name``;
              allowlist / denylist replace the previous values.
            - ``delete`` — needs ``scope_id``.

        allowlist: Domain patterns to include (e.g.
            ``["*.example.com", "api.test.com"]``).
        denylist: Patterns to exclude.
        scope_id: Required for ``get`` / ``update`` / ``delete``.
        scope_name: Required for ``create`` / ``update``.
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    try:
        if action == "list":
            scopes = await client.list_scopes()
            return json.dumps(
                {"success": True, "scopes": [_to_tool_json(s) for s in scopes]},
                ensure_ascii=False,
                default=str,
            )
        if action == "get":
            if not scope_id:
                return json.dumps(
                    {"success": False, "error": "Scope_id is required for action='get'"},
                    ensure_ascii=False,
                    default=str,
                )
            scope = await client.get_scope(scope_id)
            if scope is None:
                return json.dumps({"success": False, "error": f"There is no scope {scope_id}"})
            return json.dumps(
                {"success": True, "scope": _to_tool_json(scope)},
                ensure_ascii=False,
                default=str,
            )
        if action == "create":
            if not scope_name:
                return json.dumps(
                    {"success": False, "error": "Scope_name is required for action='create'"},
                    ensure_ascii=False,
                    default=str,
                )
            scope = await client.create_scope(scope_name, allowlist=allowlist, denylist=denylist)
            return json.dumps(
                {"success": True, "scope": _to_tool_json(scope)},
                ensure_ascii=False,
                default=str,
            )
        if action == "update":
            if not scope_id or not scope_name:
                return json.dumps(
                    {
                        "success": False,
                        "error": "Scope_id and scope_name are required for action='update'",
                    },
                    ensure_ascii=False,
                    default=str,
                )
            scope = await client.update_scope(
                scope_id, scope_name, allowlist=allowlist, denylist=denylist
            )
            return json.dumps(
                {"success": True, "scope": _to_tool_json(scope)},
                ensure_ascii=False,
                default=str,
            )
        if not scope_id:
            return json.dumps(
                {"success": False, "error": "Scope_id is required for action='delete'"},
                ensure_ascii=False,
                default=str,
            )
        await client.delete_scope(scope_id)
        return json.dumps(
            {
                "success": True,
                "deleted": scope_id,
                "message": f"Scope {scope_id} deleted",
            },
            ensure_ascii=False,
            default=str,
        )
    except Exception as exc:  # noqa: BLE001
        return _err("scope_rules", exc)
