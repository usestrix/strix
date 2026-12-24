"""Search and repeat the recorded traffic, for Python scripts in the sandbox.

    from proxy_api import list_requests, view_request, repeat_request

The host runs this file too: ``proxy_api.py serve`` answers the calls of the proxy tools
(see ``sandbox_backend.py``), and ``proxy_api.py index`` keeps the search index current.
Only the standard library is used.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from strix.tools.proxy.backend import (
    Exchange,
    HistoryPage,
    HistoryScope,
    ProxyError,
    ReplayOutcome,
    Target,
)
from strix.tools.proxy.history_store import HistoryStore
from strix.tools.proxy.message import modified, response_summary


if TYPE_CHECKING:
    from strix.tools.proxy.backend import SitemapDepth, SortBy, SortOrder


PROXY = ("127.0.0.1", 48080)
HISTORY = Path("/home/pentester/.amberowl-proxy/history.db")
_SENDER = "/usr/local/bin/amberowl-proxy"
_ANSWER_SECONDS = 30
_SENDER_SECONDS = 150  # connecting and TLS have limits of their own
_START_SECONDS = 40.0


def _store() -> HistoryStore:
    return HistoryStore(Path(os.environ.get("AMBEROWL_HISTORY", HISTORY)))


def list_requests(
    search: str | None = None,
    *,
    first: int = 50,
    after: str | None = None,
    sort_by: SortBy = "timestamp",
    sort_order: SortOrder = "desc",
    scope_id: str | None = None,
) -> HistoryPage:
    """Recorded requests that match ``search``, for example ``host=shop.test status>=400``.

    Each of ``.rows`` has ``.request`` (id, host, port, method, path, query, is_tls,
    created_at) and ``.response`` (status_code, length, roundtrip_ms) or None.
    """
    with _store() as store:
        return store.list_requests(
            filter_=search,
            first=first,
            after=after,
            sort_by=sort_by,
            sort_order=sort_order,
            scope_id=scope_id,
        )


def view_request(request_id: str | int) -> Exchange:
    """The exchange with ``.request_raw`` and ``.response_raw`` as bytes."""
    with _store() as store:
        found = store.get_exchange(str(request_id))
    if found is None:
        raise ProxyError(f"Request {request_id} not found")
    return found


def repeat_request(
    request_id: str | int, modifications: dict[str, Any] | None = None
) -> ReplayOutcome:
    """Send a recorded request again, changed by ``url``, ``params``, ``headers``,
    ``body`` or ``cookies``. Everything else stays byte for byte the same.

    ``.response_raw`` holds the answer, ``.request_id`` the id of the new exchange.
    """
    recorded = view_request(request_id)
    if problem := recorded.why_not_repeatable(new_body="body" in (modifications or {})):
        raise ProxyError(problem)
    draft = modified(recorded.request, recorded.request_raw or b"", modifications or {})
    target = draft.target
    return send_request(
        draft.request.encode(), host=target.host, port=target.port, is_tls=target.is_tls
    )


def send_request(raw: bytes, *, host: str, port: int, is_tls: bool) -> ReplayOutcome:
    """Send exactly these bytes, valid HTTP or not, and record the exchange."""
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    history = os.environ.get("AMBEROWL_HISTORY", str(HISTORY))
    command = [os.environ.get("AMBEROWL_PROXY", _SENDER), "send", "-history", history]
    command += ["-target", target, "-limit", f"{_ANSWER_SECONDS}s", f"-tls={str(is_tls).lower()}"]
    if upstream := os.environ.get("STRIX_PROXY_UPSTREAM"):
        command += ["-upstream", upstream]
    try:
        done = subprocess.run(  # noqa: S603  # nosec B603
            command, input=raw, capture_output=True, check=False, timeout=_SENDER_SECONDS
        )
    except subprocess.TimeoutExpired as exc:
        raise ProxyError("The sender did not end. The request may have reached the target") from exc
    if done.returncode != 0:
        said = done.stderr.decode("utf-8", "replace").strip()[-500:]
        raise ProxyError(f"The sender failed: {said}")
    found = json.loads(done.stdout)
    response = found.get("response")
    return ReplayOutcome(
        ok=response is not None,
        request_id=str(found["id"]),
        error=found.get("error"),
        elapsed_ms=int(found["elapsed_ms"]),
        response_raw=None if response is None else base64.b64decode(response),
        note=found.get("note"),
    )


def list_sitemap(
    parent_id: str | None = None,
    *,
    scope_id: str | None = None,
    depth: SitemapDepth = "DIRECT",
    page: int = 1,
) -> dict[str, Any]:
    """The hosts, or what lies below ``parent_id``; ``depth="ALL"`` lists every endpoint."""
    with _store() as store:
        return store.sitemap(scope_id=scope_id, parent_id=parent_id, depth=depth, page=page)


def view_sitemap_entry(entry_id: str) -> dict[str, Any]:
    """An entry with its newest requests and the names of its parameters."""
    with _store() as store:
        return store.sitemap_entry(entry_id)


def scope_rules(
    action: Literal["get", "list", "create", "update", "delete"],
    *,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
    scope_id: str | None = None,
    scope_name: str | None = None,
) -> HistoryScope | list[HistoryScope] | None:
    """Named filters for the recorded traffic, for ``scope_id`` of the other functions."""
    if action in {"get", "update", "delete"} and not scope_id:
        raise ProxyError(f"scope_id is required for {action}")
    if action in {"create", "update"} and not scope_name:
        raise ProxyError(f"scope_name is required for {action}")
    number, name = scope_id or "", scope_name or ""
    with _store() as store:
        if action == "list":
            return store.list_scopes()
        if action == "get":
            return store.get_scope(number)
        if action == "create":
            return store.create_scope(name, allowlist=allowlist, denylist=denylist)
        if action == "update":
            return store.update_scope(number, name, allowlist=allowlist, denylist=denylist)
        store.delete_scope(number)
        return None


# --- calls of the host ---


def _wait_for_proxy() -> None:
    deadline = time.monotonic() + _START_SECONDS
    while True:
        try:
            socket.create_connection(PROXY, timeout=1).close()
        except OSError as exc:
            if time.monotonic() > deadline:
                raise ProxyError("The proxy in the sandbox did not start") from exc
            time.sleep(0.1)
        else:
            return


def _call(store: HistoryStore, method: str, arguments: dict[str, Any]) -> Any:
    if method == "replay":
        target = Target(**arguments["target"])
        raw = base64.b64decode(arguments["raw"])
        return send_request(raw, host=target.host, port=target.port, is_tls=target.is_tls)
    return getattr(store, method)(**arguments)


def _as_json(value: Any) -> Any:
    if isinstance(value, bytes):
        return base64.b64encode(value).decode()
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, set):
        return sorted(value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {field.name: getattr(value, field.name) for field in dataclasses.fields(value)}
    raise TypeError(type(value).__name__)


def _serve() -> None:
    """Answer one call after the other, each a line of JSON, until the host is gone.

    The empty line before an answer tells the host that the call has begun.
    """
    store: HistoryStore | None = None
    for line in sys.stdin.buffer:
        sys.stdout.write("\n")
        sys.stdout.flush()
        asked = json.loads(line)
        # Ends the process even inside a regular expression, which no exception could.
        signal.alarm(asked["seconds"])
        answer: dict[str, Any] = {"id": asked["id"]}
        try:
            if asked["method"] == "wait":  # the folder of the history may not be there yet
                _wait_for_proxy()
                answer["result"] = None
            else:
                store = store or _store()
                answer["result"] = _call(store, asked["method"], asked["arguments"])
        except ProxyError as exc:
            answer["error"] = str(exc)
        text = json.dumps(answer, default=_as_json)
        signal.alarm(0)
        sys.stdout.write(f"{text}\n")
        sys.stdout.flush()


def main(arguments: list[str]) -> int:
    if arguments == ["serve"]:
        _serve()
    elif arguments == ["index"]:
        with _store() as store:
            store.keep_indexed()
    else:
        sys.stderr.write("usage: proxy_api.py serve | index\n")
        return 2
    return 0


__all__ = [
    "list_requests",
    "list_sitemap",
    "repeat_request",
    "response_summary",
    "scope_rules",
    "send_request",
    "view_request",
    "view_sitemap_entry",
]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
