"""A Caido SDK client without a Caido, for the tests of the proxy tools."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any


WHEN = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
RAW_REQUEST = b"GET /api/orders/7?full=1 HTTP/1.1\r\nHost: shop.test\r\nCookie: s=1\r\n\r\n"
RAW_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"


@dataclass
class SdkScope:
    """The fields of the SDK's scope."""

    id: str
    name: str
    allowlist: list[str] = field(default_factory=list)
    denylist: list[str] = field(default_factory=list)
    indexed: bool = True


class _Listing:
    def __init__(self, client: FakeSdkClient) -> None:
        self._client = client
        self._call: dict[str, Any] = {}

    def _with(self, **more: Any) -> _Listing:
        self._call.update(more)
        return self

    def first(self, count: int) -> _Listing:
        return self._with(first=count)

    def filter(self, code: str) -> _Listing:
        return self._with(filter=code)

    def after(self, cursor: str) -> _Listing:
        return self._with(after=cursor)

    def scope(self, scope_id: str) -> _Listing:
        return self._with(scope=scope_id)

    def ascending(self, target: str, name: str) -> _Listing:
        return self._with(order=("asc", target, name))

    def descending(self, target: str, name: str) -> _Listing:
        return self._with(order=("desc", target, name))

    async def execute(self) -> Any:
        self._client.listed.append(self._call)
        if self._client.error is not None:
            raise self._client.error
        return SimpleNamespace(
            edges=self._client.edges,
            page_info=SimpleNamespace(
                has_next_page=True, has_previous_page=False, start_cursor="c1", end_cursor="c2"
            ),
        )


def edge(number: int, *, status: int | None = 200, roundtrip: int = 0) -> Any:
    request = SimpleNamespace(
        id=str(number),
        host="shop.test",
        port=443,
        method="GET",
        path="/api/orders/7",
        query="full=1",
        is_tls=True,
        created_at=WHEN,
        raw=RAW_REQUEST,
    )
    response = None
    if status is not None:
        response = SimpleNamespace(
            id=f"r{number}",
            status_code=status,
            length=len(RAW_RESPONSE),
            created_at=WHEN,
            roundtrip_time=roundtrip,
            raw=RAW_RESPONSE,
        )
    return SimpleNamespace(
        cursor=f"c{number}", node=SimpleNamespace(request=request, response=response)
    )


def _sitemap_node(number: str) -> dict[str, Any]:
    return {
        "id": number,
        "kind": "DOMAIN",
        "label": "shop.test",
        "hasDescendants": True,
        "metadata": {"isTls": True, "port": 443},
        "request": {
            "method": "GET",
            "path": "/api",
            "response": {"statusCode": 200, "length": 5, "roundtripTime": 3},
        },
    }


class FakeSdkClient:
    """Two captured requests, one scope, one sitemap entry; replays always answer."""

    def __init__(self) -> None:
        self.edges = [edge(1, roundtrip=12), edge(2, status=None)]
        self.scopes = {"5": SdkScope("5", "shop", ["*.shop.test"], ["*.gif"])}
        self.error: Exception | None = None
        self.listed: list[dict[str, Any]] = []
        self.sent: list[bytes] = []
        self.closed = False
        self.request = SimpleNamespace(list=lambda: _Listing(self), get=self._request)
        self.graphql = SimpleNamespace(query=self._query, mutation=self._start)
        self.replay = SimpleNamespace(
            sessions=SimpleNamespace(create=self._session),
            entries=SimpleNamespace(get=self._entry),
        )
        self.scope = SimpleNamespace(
            list=self._scopes,
            get=self._scope,
            create=self._create,
            update=self._update,
            delete=self._delete,
        )

    async def aclose(self) -> None:
        self.closed = True

    async def _request(self, request_id: str, _options: Any) -> Any:
        return next((e.node for e in self.edges if e.node.request.id == request_id), None)

    async def _query(self, document: str, variables: dict[str, Any]) -> dict[str, Any]:
        if "RequestExists" in document:
            known = await self._request(variables["id"], None)
            return {"request": {"id": variables["id"]} if known else None}
        if "sitemapRootEntries" in document:
            return {
                "sitemapRootEntries": {
                    "edges": [{"node": _sitemap_node("1")}],
                    "count": {"value": 1},
                }
            }
        if "sitemapDescendantEntries" in document:
            return {
                "sitemapDescendantEntries": {
                    "edges": [{"node": _sitemap_node(str(n))} for n in range(2, 40)],
                    "count": {"value": 38},
                }
            }
        if variables["id"] != "1":
            return {"sitemapEntry": None}
        related = {"edges": [{"node": _sitemap_node("1")["request"]}], "count": {"value": 1}}
        return {"sitemapEntry": {**_sitemap_node("1"), "requests": related}}

    async def _session(self) -> Any:
        return SimpleNamespace(id="s1")

    async def _start(self, _document: str, variables: dict[str, Any]) -> dict[str, Any]:
        self.sent.append(base64.b64decode(variables["input"]["raw"]))
        return {"startReplayTask": {"error": None, "task": {"replayEntry": {"id": "e1"}}}}

    async def _entry(self, _entry_id: str) -> Any:
        return SimpleNamespace(
            request=SimpleNamespace(id="99"),
            response=SimpleNamespace(raw=RAW_RESPONSE),
            error=None,
        )

    async def _scopes(self) -> list[SdkScope]:
        return list(self.scopes.values())

    async def _scope(self, scope_id: str) -> SdkScope | None:
        return self.scopes.get(scope_id)

    async def _create(self, options: Any) -> SdkScope:
        return SdkScope("6", options.name, options.allowlist, options.denylist)

    async def _update(self, scope_id: str, options: Any) -> SdkScope:
        return SdkScope(scope_id, options.name, options.allowlist, options.denylist)

    async def _delete(self, scope_id: str) -> None:
        del self.scopes[scope_id]
