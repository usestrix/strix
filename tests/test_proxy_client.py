"""Tests for the shared Caido client lifecycle and proxy call serialization.

Covers the caching + serialization guarantees of ``caido_api.call_with_client``
(the sandbox-imported path) and ``proxy.tools._call`` (the host-side path). The
Caido GraphQL transport is not concurrency-safe, so both paths must run one
call at a time against the shared client.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any, ClassVar, cast

import pytest
from caido_sdk_client.errors import OperationUserError

from strix.runtime.caido_handle import CaidoBootstrapHandle
from strix.tools.proxy import caido_api, tools


if TYPE_CHECKING:
    from collections.abc import Iterator


class _FakeClient:
    def __init__(self, name: str) -> None:
        self.name = name
        self.closed = False
        self.graphql: Any = None

    async def aclose(self) -> None:
        self.closed = True


@pytest.fixture(autouse=True)
def _clear_cache() -> Iterator[None]:
    caido_api._CLIENT_CACHE.clear()
    yield
    caido_api._CLIENT_CACHE.clear()


async def test_call_with_client_reuses_cached_client(monkeypatch: pytest.MonkeyPatch) -> None:
    cached = _FakeClient("cached")
    caido_api._CLIENT_CACHE["default"] = cast("Any", cached)

    async def _new() -> Any:
        raise AssertionError("_new_client must not run when a client is cached")

    monkeypatch.setattr(caido_api, "_new_client", _new)

    seen: dict[str, Any] = {}

    async def fn(client: Any) -> str:
        seen["client"] = client
        return "ok"

    assert await caido_api.call_with_client(fn) == "ok"
    assert seen["client"] is cached


async def test_call_with_client_creates_and_caches_when_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = _FakeClient("fresh")

    async def _new() -> Any:
        return created

    monkeypatch.setattr(caido_api, "_new_client", _new)

    seen: dict[str, Any] = {}

    async def fn(client: Any) -> str:
        seen["client"] = client
        return "ok"

    assert await caido_api.call_with_client(fn) == "ok"
    assert seen["client"] is created
    assert caido_api._CLIENT_CACHE["default"] is created


async def test_failed_init_does_not_poison_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _new() -> Any:
        raise ConnectionRefusedError("caido not up yet")

    monkeypatch.setattr(caido_api, "_new_client", _new)

    async def fn(_client: Any) -> str:
        return "unreachable"

    with pytest.raises(ConnectionRefusedError):
        await caido_api.call_with_client(fn)
    assert "default" not in caido_api._CLIENT_CACHE


async def test_call_with_client_propagates_errors() -> None:
    cached = _FakeClient("cached")
    caido_api._CLIENT_CACHE["default"] = cast("Any", cached)

    async def fn(_client: Any) -> str:
        raise ValueError("Invalid HTTPQL filter")

    with pytest.raises(ValueError, match="Invalid HTTPQL"):
        await caido_api.call_with_client(fn)
    assert caido_api._CLIENT_CACHE["default"] is cached


async def test_call_with_client_serializes_concurrent_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    caido_api._CLIENT_CACHE["default"] = cast("Any", _FakeClient("shared"))

    async def _new() -> Any:
        raise AssertionError("no new client expected")

    monkeypatch.setattr(caido_api, "_new_client", _new)

    state = {"active": 0, "max": 0}

    async def fn(_client: Any) -> str:
        state["active"] += 1
        state["max"] = max(state["max"], state["active"])
        await asyncio.sleep(0.01)
        state["active"] -= 1
        return "ok"

    await asyncio.gather(*(caido_api.call_with_client(fn) for _ in range(6)))
    assert state["max"] == 1


async def test_host_call_serializes_concurrent_calls() -> None:
    client = _FakeClient("host")
    state = {"active": 0, "max": 0}

    async def fn(_client: Any) -> str:
        state["active"] += 1
        state["max"] = max(state["max"], state["active"])
        await asyncio.sleep(0.01)
        state["active"] -= 1
        return "ok"

    await asyncio.gather(*(tools._call(cast("Any", client), fn) for _ in range(6)))
    assert state["max"] == 1


def _headers_named(raw: bytes, name: str) -> list[str]:
    head = raw.decode("utf-8").split("\r\n\r\n", 1)[0]
    return [
        line.split(":", 1)[1].strip()
        for line in head.split("\r\n")[1:]
        if line.split(":", 1)[0].strip().lower() == name.lower()
    ]


def test_build_raw_request_recomputes_content_length_for_modified_body() -> None:
    # The captured request declared Content-Length: 12 (original body); the
    # replayed body is longer. The emitted request must carry exactly one
    # Content-Length equal to the ACTUAL body length, or the target truncates
    # the modified payload (or the connection desyncs).
    body = '{"user":"a\' OR 1=1 -- injected long payload"}'
    _conn, raw = caido_api.build_raw_request(
        method="POST",
        url="https://example.com/login",
        headers={"content-length": "12", "Content-Type": "application/json"},
        body=body,
    )
    sent_body = raw.decode("utf-8").split("\r\n\r\n", 1)[1]
    assert sent_body == body
    assert _headers_named(raw, "Content-Length") == [str(len(body.encode("utf-8")))]


def test_build_raw_request_drops_transfer_encoding_for_modified_body() -> None:
    body = '{"user":"updated"}'
    _conn, raw = caido_api.build_raw_request(
        method="POST",
        url="https://example.com/login",
        headers={
            "tRaNsFeR-EnCoDiNg": "chunked",
            "Content-Length": "7",
            "Content-Type": "application/json",
        },
        body=body,
    )
    assert _headers_named(raw, "Transfer-Encoding") == []
    assert _headers_named(raw, "Content-Length") == [str(len(body.encode("utf-8")))]


def test_build_raw_request_drops_stale_content_length_for_empty_body() -> None:
    # A body cleared to empty must not keep the inherited (non-zero) length.
    _conn, raw = caido_api.build_raw_request(
        method="POST",
        url="https://example.com/x",
        headers={"Content-Length": "12"},
        body="",
    )
    assert _headers_named(raw, "Content-Length") == []


class _Ctx:
    def __init__(self, context: Any) -> None:
        self.context = context


async def test_ctx_client_returns_client_when_present() -> None:
    client = _FakeClient("host")
    got = await tools._ctx_client(cast("Any", _Ctx({"caido_client": client})))
    assert got is client


async def test_ctx_client_returns_none_without_client() -> None:
    assert await tools._ctx_client(cast("Any", _Ctx({}))) is None
    assert await tools._ctx_client(cast("Any", _Ctx(None))) is None


async def test_ctx_client_resolves_bootstrap_handle() -> None:
    client = _FakeClient("host")

    async def _bootstrap() -> Any:
        return client

    handle = CaidoBootstrapHandle(asyncio.ensure_future(_bootstrap()))
    got = await tools._ctx_client(cast("Any", _Ctx({"caido_client": handle})))
    assert got is client


async def test_ctx_client_degrades_when_bootstrap_failed() -> None:
    async def _bootstrap() -> Any:
        raise RuntimeError("caido never came up")

    handle = CaidoBootstrapHandle(asyncio.ensure_future(_bootstrap()))
    assert await tools._ctx_client(cast("Any", _Ctx({"caido_client": handle}))) is None


class _FakeGraphQL:
    def __init__(self, answers: dict[str, list[Any]]) -> None:
        self.answers = answers
        self.queries: list[tuple[str, dict[str, Any]]] = []

    async def query(self, document: str, variables: dict[str, Any]) -> dict[str, Any]:
        self.queries.append((document, dict(variables)))
        answer = self.answers[variables["id"]].pop(0)
        if isinstance(answer, Exception):
            raise answer
        return {"request": answer}


async def test_existing_request_ids_select_only_the_id() -> None:
    client = _FakeClient("host")
    graphql = _FakeGraphQL({"1042": [{"id": "1042"}], "1088": [None]})
    client.graphql = graphql

    existing = await tools.existing_request_ids(
        cast("Any", _Ctx({"caido_client": client})),
        ["1042", "1088"],
    )

    assert existing == {"1042"}
    assert [variables["id"] for _, variables in graphql.queries] == ["1042", "1088"]
    for document, _ in graphql.queries:
        assert "raw" not in document
        assert "{ id }" in document


async def test_existing_request_ids_retry_once_before_giving_up() -> None:
    client = _FakeClient("host")
    graphql = _FakeGraphQL(
        {
            "1042": [TimeoutError("deadline exceeded"), {"id": "1042"}],
            "1088": [TimeoutError("deadline exceeded"), TimeoutError("deadline exceeded")],
        }
    )
    client.graphql = graphql

    with pytest.raises(TimeoutError):
        await tools.existing_request_ids(
            cast("Any", _Ctx({"caido_client": client})),
            ["1042", "1088"],
        )

    assert [variables["id"] for _, variables in graphql.queries] == [
        "1042",
        "1042",
        "1088",
        "1088",
    ]


def test_err_logs_caido_errors_as_warnings(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING", logger="strix.tools.proxy.tools"):
        tools._err("list_requests", OperationUserError(""))

    [record] = caplog.records
    assert record.levelname == "WARNING"


class _FakePageInfo:
    has_next_page = False
    has_previous_page = False
    start_cursor = None
    end_cursor = None


class _FakeConnection:
    edges: ClassVar[list[Any]] = []
    page_info: ClassVar[_FakePageInfo] = _FakePageInfo()


class _FakeListBuilder:
    """The SDK's request-list builder chain, recording what the tool asks for."""

    def __init__(self, log: list[tuple[str, Any]], failures: list[int]) -> None:
        self.log = log
        self.failures = failures

    def first(self, value: int) -> _FakeListBuilder:
        self.log.append(("first", value))
        return self

    def filter(self, value: str) -> _FakeListBuilder:
        self.log.append(("filter", value))
        return self

    def after(self, value: str) -> _FakeListBuilder:
        self.log.append(("after", value))
        return self

    def scope(self, _value: str) -> _FakeListBuilder:
        return self

    def descending(self, _target: str, _field: str) -> _FakeListBuilder:
        return self

    def ascending(self, _target: str, _field: str) -> _FakeListBuilder:
        return self

    async def execute(self) -> _FakeConnection:
        if self.failures and self.failures[0] > 0:
            self.failures[0] -= 1
            raise OperationUserError("listing degraded")
        return _FakeConnection()


class _FakeProxyClient:
    def __init__(self, log: list[tuple[str, Any]], failures: list[int]) -> None:
        self._log = log
        self._failures = failures
        self.request = self

    def list(self) -> _FakeListBuilder:
        return _FakeListBuilder(self._log, self._failures)


def test_narrowed_listing_filter_keeps_the_callers_clauses() -> None:
    windowed, since = tools._narrowed_listing_filter('req.method.eq:"GET"')
    assert windowed == f'(req.method.eq:"GET") AND req.created_at.gt:"{since}"'
    assert since.endswith("Z")


def test_narrowed_listing_filter_uses_the_window_alone_without_a_filter() -> None:
    windowed, since = tools._narrowed_listing_filter(None)
    assert windowed == f'req.created_at.gt:"{since}"'


def test_narrowed_listing_filter_respects_an_existing_created_at_clause() -> None:
    original = 'req.created_at.gt:"2026-01-01T00:00:00Z"'
    assert tools._narrowed_listing_filter(original)[0] == original


async def test_list_requests_retries_narrowed_when_the_full_listing_fails() -> None:
    log: list[tuple[str, Any]] = []
    _connection, narrowed = await tools._list_connection(
        _FakeProxyClient(log, [1]),
        httpql_filter='req.method.eq:"GET"',
        first=50,
        after=None,
        sort_by="timestamp",
        sort_order="desc",
        scope_id=None,
    )
    assert narrowed is not None
    assert narrowed["first"] == 10
    filters = [value for name, value in log if name == "filter"]
    assert [value for name, value in log if name == "first"] == [50, 10]
    assert filters[0] == 'req.method.eq:"GET"'
    assert filters[1].startswith('(req.method.eq:"GET") AND req.created_at.gt:')


async def test_list_requests_reports_the_original_error_when_the_narrowed_retry_also_fails() -> (
    None
):
    with pytest.raises(OperationUserError):
        await tools._list_connection(
            _FakeProxyClient([], [2]),
            httpql_filter=None,
            first=50,
            after=None,
            sort_by="timestamp",
            sort_order="desc",
            scope_id=None,
        )
