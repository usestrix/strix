"""``ProxyBackend`` on top of Caido. Besides the bootstrap, the only host code using its SDK."""

from __future__ import annotations

import asyncio
import base64
import functools
from typing import TYPE_CHECKING, Any

from strix.tools.proxy import caido_api
from strix.tools.proxy.backend import (
    Exchange,
    HistoryPage,
    HistoryRow,
    HistoryScope,
    ProxyError,
    RawRequest,
    ReplayOutcome,
    RequestInfo,
    ResponseInfo,
    Target,
)


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from caido_sdk_client import Client

    from strix.tools.proxy.caido_api import SitemapDepth, SortBy, SortOrder


_REQUEST_EXISTS_QUERY = "query RequestExists($id: ID!) { request(id: $id) { id } }"
_REQUEST_EXISTS_ATTEMPTS = 2
# Not the SDK's listing: that one only works with every response body included.
_RAW_REQUESTS_QUERY = """
query RawRequests($first: Int, $filter: HTTPQLInput) {
  requests(first: $first, filter: $filter, order: {by: CREATED_AT, ordering: DESC}) {
    edges { node { id host port isTls raw } }
  }
}
"""


def raw_request(
    *, method: str, url: str, headers: dict[str, str], body: str
) -> tuple[Target, bytes]:
    """``caido_api.build_raw_request`` without the SDK's type in the result."""
    connection, raw = caido_api.build_raw_request(
        method=method, url=url, headers=headers, body=body
    )
    return Target(str(connection.host), int(connection.port), bool(connection.is_tls)), raw


def _request_info(request: Any) -> RequestInfo:
    return RequestInfo(
        id=str(request.id),
        host=request.host,
        port=request.port,
        method=request.method,
        path=request.path,
        query=request.query,
        is_tls=request.is_tls,
        created_at=request.created_at,
    )


def _response_info(response: Any) -> ResponseInfo | None:
    if response is None:
        return None
    return ResponseInfo(
        id=str(response.id),
        status_code=response.status_code,
        length=response.length,
        created_at=response.created_at,
        # Caido leaves 0 where it did not measure, notably for traffic through an upstream proxy.
        roundtrip_ms=response.roundtrip_time or None,
    )


def _scope(scope: Any) -> HistoryScope:
    return HistoryScope(
        id=str(scope.id),
        name=scope.name,
        allowlist=list(scope.allowlist),
        denylist=list(scope.denylist),
        indexed=scope.indexed,
    )


async def _request_exists(client: Client, *, request_id: str) -> bool:
    data = await client.graphql.query(_REQUEST_EXISTS_QUERY, {"id": request_id})
    return bool(data) and data.get("request") is not None


class CaidoBackend:
    """Create one per client: the lock in here is what keeps its calls apart."""

    def __init__(self, client: Client) -> None:
        self._client = client
        # The GraphQL transport all agents share is not safe for concurrent use:
        # parallel calls raise "Transport is already connected".
        self._lock = asyncio.Lock()

    async def _call[T](self, fn: Callable[[Client], Awaitable[T]]) -> T:
        from caido_sdk_client import BaseError  # slow to import, see caido_api

        async with self._lock:
            try:
                return await fn(self._client)
            except BaseError as exc:
                raise ProxyError(str(exc) or type(exc).__name__) from exc

    async def list_requests(
        self,
        *,
        filter_: str | None = None,
        first: int = 50,
        after: str | None = None,
        sort_by: SortBy = "timestamp",
        sort_order: SortOrder = "desc",
        scope_id: str | None = None,
    ) -> HistoryPage:
        connection = await self._call(
            lambda client: caido_api.list_requests_with_client(
                client,
                httpql_filter=filter_,
                first=first,
                after=after,
                sort_by=sort_by,
                sort_order=sort_order,
                scope_id=scope_id,
            )
        )
        return HistoryPage(
            rows=[
                HistoryRow(
                    edge.cursor,
                    _request_info(edge.node.request),
                    _response_info(edge.node.response),
                )
                for edge in connection.edges
            ],
            has_next=connection.page_info.has_next_page,
            has_previous=connection.page_info.has_previous_page,
            start_cursor=connection.page_info.start_cursor,
            end_cursor=connection.page_info.end_cursor,
        )

    async def list_raw_requests(self, filter_: str, *, first: int) -> list[RawRequest]:
        data = await self._call(
            lambda client: client.graphql.query(
                _RAW_REQUESTS_QUERY, variables={"first": first, "filter": {"code": filter_}}
            )
        )
        nodes: list[dict[str, Any]] = [edge["node"] for edge in data["requests"]["edges"]]
        return [
            RawRequest(
                id=str(node["id"]),
                host=str(node["host"]),
                port=int(node["port"]),
                is_tls=bool(node["isTls"]),
                raw=base64.b64decode(node["raw"]),
            )
            for node in nodes
        ]

    async def get_exchange(self, request_id: str) -> Exchange | None:
        found = await self._call(
            lambda client: caido_api.get_request_with_client(client, request_id)
        )
        if found is None:
            return None
        return Exchange(
            request=_request_info(found.request),
            request_raw=found.request.raw,
            response_raw=found.response.raw if found.response is not None else None,
        )

    async def existing_ids(self, request_ids: list[str]) -> set[str]:
        # Request IDs are not an HTTPQL field, so each one is resolved by id. Only
        # the id is selected: pulling the raw request and response bodies just to
        # learn whether a row exists is what made this time out on busy projects.
        existing: set[str] = set()
        for request_id in request_ids:
            look = functools.partial(_request_exists, request_id=request_id)
            for attempt in range(1, _REQUEST_EXISTS_ATTEMPTS + 1):
                try:
                    exists = await self._call(look)
                except Exception:
                    if attempt == _REQUEST_EXISTS_ATTEMPTS:
                        raise
                    continue
                if exists:
                    existing.add(request_id)
                break
        return existing

    async def replay(self, raw: bytes, target: Target) -> ReplayOutcome:
        from caido_sdk_client.types import ConnectionInfoInput

        connection = ConnectionInfoInput(host=target.host, port=target.port, is_tls=target.is_tls)
        sent = await self._call(
            lambda client: caido_api.replay_send_raw(client, raw=raw, connection=connection)
        )
        return ReplayOutcome(
            ok=sent["status"] == "DONE",
            request_id=sent["request_id"],
            error=sent["error"],
            elapsed_ms=sent["elapsed_ms"],
            response_raw=sent["response_raw"],
            session_id=sent["session_id"],
        )

    async def sitemap(
        self,
        *,
        scope_id: str | None = None,
        parent_id: str | None = None,
        depth: SitemapDepth = "DIRECT",
        page: int = 1,
    ) -> dict[str, Any]:
        return await self._call(
            lambda client: caido_api.list_sitemap_with_client(
                client, scope_id=scope_id, parent_id=parent_id, depth=depth, page=page
            )
        )

    async def sitemap_entry(self, entry_id: str) -> dict[str, Any]:
        return await self._call(
            lambda client: caido_api.view_sitemap_entry_with_client(client, entry_id)
        )

    async def list_scopes(self) -> list[HistoryScope]:
        return [_scope(scope) for scope in await self._call(caido_api.scope_list)]

    async def get_scope(self, scope_id: str) -> HistoryScope | None:
        found = await self._call(lambda client: caido_api.scope_get(client, scope_id))
        return None if found is None else _scope(found)

    async def create_scope(
        self, name: str, *, allowlist: list[str] | None = None, denylist: list[str] | None = None
    ) -> HistoryScope:
        return _scope(
            await self._call(
                lambda client: caido_api.scope_create(
                    client, name=name, allowlist=allowlist, denylist=denylist
                )
            )
        )

    async def update_scope(
        self,
        scope_id: str,
        name: str,
        *,
        allowlist: list[str] | None = None,
        denylist: list[str] | None = None,
    ) -> HistoryScope:
        return _scope(
            await self._call(
                lambda client: caido_api.scope_update(
                    client, scope_id, name=name, allowlist=allowlist, denylist=denylist
                )
            )
        )

    async def delete_scope(self, scope_id: str) -> None:
        await self._call(lambda client: caido_api.scope_delete(client, scope_id))

    async def aclose(self) -> None:
        # Not behind the lock: a hanging call must not keep a scan from ending.
        await self._client.aclose()
