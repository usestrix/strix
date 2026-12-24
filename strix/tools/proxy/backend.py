"""What amberowl needs from the proxy that records a scan's traffic.

The proxy tools, the replaying tools and the coverage hints use only this
interface. ``sandbox_backend.py`` implements it for the proxy in the sandbox. Only
the standard library is used, so the module also works inside the sandbox.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, Protocol


if TYPE_CHECKING:
    from datetime import datetime


RequestPart = Literal["request", "response"]
SortBy = Literal[
    "timestamp",
    "host",
    "method",
    "path",
    "status_code",
    "response_time",
    "response_size",
    "source",
]
SortOrder = Literal["asc", "desc"]
SitemapDepth = Literal["DIRECT", "ALL"]


class ProxyError(Exception):
    """The proxy refused a call or failed at it, for example over a bad filter."""


# From the proxy, see cutNote in containers/proxy/session.go.
_CUT_BODY = "bytes of the request body were recorded"


@dataclass(frozen=True)
class RequestInfo:
    """A recorded request. ``id`` is a number as text and grows with each request."""

    id: str
    host: str
    port: int
    method: str
    path: str
    query: str
    is_tls: bool
    created_at: datetime


@dataclass(frozen=True)
class ResponseInfo:
    id: str
    status_code: int
    length: int
    created_at: datetime
    roundtrip_ms: int | None  # None: not measured


@dataclass(frozen=True)
class HistoryRow:
    cursor: str
    request: RequestInfo
    response: ResponseInfo | None


@dataclass(frozen=True)
class HistoryPage:
    """Cursors are only valid for the same filter and order.

    ``total`` counts what matches the filter on all pages; None when that takes long.
    """

    rows: list[HistoryRow]
    has_next: bool
    has_previous: bool
    start_cursor: str | None
    end_cursor: str | None
    total: int | None = None


@dataclass(frozen=True)
class RawRequest:
    id: str
    host: str
    port: int
    is_tls: bool
    raw: bytes


@dataclass(frozen=True)
class Exchange:
    """A request with its response as HTTP/1.1 text.

    An HTTP/1 request is byte for byte what was sent; an HTTP/2 request is written
    the same way. The body of the response is readable: without compression and
    without the framing of chunks. ``note`` says what is odd about the exchange.
    """

    request: RequestInfo
    request_raw: bytes | None
    response_raw: bytes | None
    note: str | None = None

    def why_not_repeatable(self, *, new_body: bool) -> str | None:
        """The reason why this entry cannot be sent again as a request."""
        if self.request.method == "WEBSOCKET":
            return "This is a WebSocket message. Only the request that opened it can be repeated"
        if not new_body and _CUT_BODY in (self.note or ""):
            return "The recorded request body is not complete. Give a new body, or send it yourself"
        return None


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    is_tls: bool


@dataclass(frozen=True)
class ReplayOutcome:
    """``ok`` means that an answer came. ``request_id`` names the replay in the history.

    ``error`` says why there is no answer, ``note`` what is odd about the one that came.
    """

    ok: bool
    request_id: str | None
    error: str | None
    elapsed_ms: int
    response_raw: bytes | None
    note: str | None = None


@dataclass(frozen=True)
class HistoryScope:
    """A filter for the recorded traffic. It never limits what a scan may attack."""

    id: str
    name: str
    allowlist: list[str]
    denylist: list[str]


class ProxyBackend(Protocol):
    """The recorded traffic of one scan, and replays into the target.

    ``filter_`` is written in the language that the ``list_requests`` tool
    explains to the agents. A call the proxy refuses raises ``ProxyError``;
    timeouts and cancellations come through as they are. Agents call this at the
    same time, so an implementation has to cope with concurrent calls.
    """

    async def list_requests(
        self,
        *,
        filter_: str | None = None,
        first: int = 50,
        after: str | None = None,
        sort_by: SortBy = "timestamp",
        sort_order: SortOrder = "desc",
        scope_id: str | None = None,
    ) -> HistoryPage: ...

    async def list_raw_requests(self, filter_: str, *, first: int) -> list[RawRequest]:
        """The newest matching requests without their responses, each up to 64 KiB."""
        ...

    async def get_exchange(self, request_id: str) -> Exchange | None: ...

    async def existing_ids(self, request_ids: list[str]) -> set[str]: ...

    async def replay(self, raw: bytes, target: Target) -> ReplayOutcome:
        """Send exactly ``raw`` to ``target`` and record it. Callers check the scope before."""
        ...

    async def sitemap(
        self,
        *,
        scope_id: str | None = None,
        parent_id: str | None = None,
        depth: SitemapDepth = "DIRECT",
        page: int = 1,
    ) -> dict[str, Any]:
        """One page of the hosts, or of what lies below ``parent_id``."""
        ...

    async def sitemap_entry(self, entry_id: str) -> dict[str, Any]: ...

    async def list_scopes(self) -> list[HistoryScope]: ...

    async def get_scope(self, scope_id: str) -> HistoryScope | None: ...

    async def create_scope(
        self, name: str, *, allowlist: list[str] | None = None, denylist: list[str] | None = None
    ) -> HistoryScope: ...

    async def update_scope(
        self,
        scope_id: str,
        name: str,
        *,
        allowlist: list[str] | None = None,
        denylist: list[str] | None = None,
    ) -> HistoryScope: ...

    async def delete_scope(self, scope_id: str) -> None: ...
