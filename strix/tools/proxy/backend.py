"""What amberowl needs from the proxy that records a scan's traffic.

The proxy tools, the replaying tools and the coverage hints use only this
interface, so the proxy behind it can be replaced. Nothing here imports a proxy
or its SDK. ``caido_backend.py`` is the implementation in use.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol


if TYPE_CHECKING:
    from datetime import datetime

    from strix.tools.proxy.caido_api import SitemapDepth, SortBy, SortOrder


class ProxyError(Exception):
    """The proxy refused a call or failed at it, for example over a bad filter."""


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
    """Cursors are only valid for the same filter and order."""

    rows: list[HistoryRow]
    has_next: bool
    has_previous: bool
    start_cursor: str | None
    end_cursor: str | None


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

    Only for replays is this byte for byte what was sent: a recorded HTTP/2
    request, for one, has no such text of its own.
    """

    request: RequestInfo
    request_raw: bytes | None
    response_raw: bytes | None


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    is_tls: bool


@dataclass(frozen=True)
class ReplayOutcome:
    """``ok`` means that an answer came. ``request_id`` names the replay in the history."""

    ok: bool
    request_id: str | None
    error: str | None
    elapsed_ms: int
    response_raw: bytes | None
    session_id: str | None = None


@dataclass(frozen=True)
class HistoryScope:
    """A filter for the recorded traffic. It never limits what a scan may attack."""

    id: str
    name: str
    allowlist: list[str]
    denylist: list[str]
    indexed: bool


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
        """The newest matching requests in full, without their responses."""
        ...

    async def get_exchange(self, request_id: str) -> Exchange | None: ...

    async def existing_ids(self, request_ids: list[str]) -> set[str]: ...

    async def replay(self, raw: bytes, target: Target) -> ReplayOutcome:
        """Send ``raw`` to ``target`` and record it. Callers check the scan scope before."""
        ...

    async def sitemap(
        self,
        *,
        scope_id: str | None = None,
        parent_id: str | None = None,
        depth: SitemapDepth = "DIRECT",
        page: int = 1,
    ) -> dict[str, Any]: ...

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

    async def aclose(self) -> None: ...
