# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""What amberowl needs from the proxy that records a scan's traffic.

The proxy tools, the replaying tools and the coverage hints use only this
interface. ``sandbox_backend.py`` implements it for owlpellet in the sandbox, whose
types it uses.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol


if TYPE_CHECKING:
    from owlpellet.backend import (
        Exchange,
        HistoryPage,
        HistoryScope,
        RawRequest,
        ReplayOutcome,
        SitemapDepth,
        SortBy,
        SortOrder,
        Target,
    )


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
