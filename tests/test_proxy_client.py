"""Tests for the shared Caido client lifecycle and the isolation of proxy calls.

Each call runs on its own connection, so one that fails or stalls must not
affect the others, from sandbox scripts (``caido_api``) or the host-side tools.
"""

from __future__ import annotations

import asyncio
import base64
import json
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool_context import ToolContext
from aiohttp import web
from aiohttp.test_utils import TestServer
from caido_sdk_client import Client
from caido_sdk_client.errors import OperationUserError

from strix.runtime.caido_handle import CaidoBootstrapHandle
from strix.tools.proxy import caido_api, tools


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Iterator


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


class _FakeCaido:
    """A GraphQL endpoint whose answer per request id is set by ``modes``."""

    def __init__(self) -> None:
        self.modes: dict[str, str] = {}
        self.release = asyncio.Event()

    async def handle(self, request: web.Request) -> web.StreamResponse:
        body = await request.json()
        request_id = (body.get("variables") or {}).get("id", "")
        mode = self.modes.get(request_id)
        if mode == "error":
            return web.json_response({"errors": [{"message": "database is locked"}]})
        if mode == "missing":
            return web.json_response({"data": {"request": None}})
        if mode == "hang":
            await self.release.wait()
        raw = base64.b64encode(f"GET /ok-{request_id} HTTP/1.1\r\n\r\n".encode()).decode()
        return web.json_response(
            {
                "data": {
                    "request": {
                        "id": request_id,
                        "host": "example.com",
                        "port": 80,
                        "path": "/",
                        "query": "",
                        "method": "GET",
                        "edited": False,
                        "isTls": False,
                        "sni": None,
                        "length": 9,
                        "alteration": "NONE",
                        "source": "INTERCEPT",
                        "createdAt": 1798583152000,
                        "metadata": {"id": "1", "color": None},
                        "fileExtension": None,
                        "raw": raw,
                        "response": None,
                    }
                }
            }
        )


@pytest.fixture
async def caido(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[tuple[_FakeCaido, Client]]:
    monkeypatch.setattr(caido_api, "_CLIENT_LOCK", asyncio.Lock())
    monkeypatch.setattr(caido_api, "_CALL_SLOTS", asyncio.Semaphore(8))
    monkeypatch.setattr(caido_api, "_REPLAY_LOCK", asyncio.Lock())
    fake = _FakeCaido()
    app = web.Application()
    app.router.add_post("/graphql", fake.handle)
    server = TestServer(app)
    await server.start_server()
    client = Client(str(server.make_url("")))
    caido_api._CLIENT_CACHE["default"] = client
    yield fake, client
    fake.release.set()
    await server.close()


@pytest.mark.usefixtures("caido")
async def test_concurrent_calls_share_a_client_without_colliding() -> None:
    ids = [str(i) for i in range(20)]
    results, errors = await caido_api.view_requests(ids)
    assert errors == {}
    assert {i: r.request.raw for i, r in results.items()} == {
        i: f"GET /ok-{i} HTTP/1.1\r\n\r\n".encode() for i in ids
    }


async def test_view_requests_keeps_good_reads_when_others_fail(
    caido: tuple[_FakeCaido, Client],
) -> None:
    fake, _ = caido
    fake.modes = {"2": "error", "3": "missing"}
    results, errors = await caido_api.view_requests(["1", "2", "3", "4"])
    assert list(results) == ["1", "4"]
    assert set(errors) == {"2", "3"}
    assert "database is locked" in errors["2"]
    assert errors["3"] == "not found"


async def test_read_all_keeps_other_helpers_results(caido: tuple[_FakeCaido, Client]) -> None:
    fake, _ = caido
    fake.modes = {"2": "error"}

    async def listing() -> str:
        return "listing"

    results, errors = await caido_api.read_all(
        {"list": listing(), "good": caido_api.view_request("1"), "bad": caido_api.view_request("2")}
    )
    assert results["list"] == "listing"
    assert results["good"].request.id == "1"
    assert list(errors) == ["bad"]


async def _view(client: Client, request_id: str) -> str:
    arguments = json.dumps({"request_id": request_id})
    ctx = ToolContext(
        context={"caido_client": client},
        tool_name="view_request",
        tool_call_id="v",
        tool_arguments=arguments,
    )
    return str(await tools.view_request.on_invoke_tool(ctx, arguments))


async def test_hung_reads_do_not_hold_up_a_healthy_read(
    caido: tuple[_FakeCaido, Client],
) -> None:
    fake, client = caido
    fake.modes = {"1": "hang", "2": "hang"}
    hung = [asyncio.create_task(_view(client, i)) for i in ("1", "2")]
    await asyncio.sleep(0.05)
    assert "/ok-3" in await asyncio.wait_for(_view(client, "3"), timeout=5)
    assert not any(task.done() for task in hung)
    fake.release.set()
    assert all("/ok-" in out for out in await asyncio.gather(*hung))


async def test_stalled_replays_do_not_hold_up_a_read(caido: tuple[_FakeCaido, Client]) -> None:
    fake, client = caido
    state = {"active": 0, "max": 0}

    async def replay(_client: Any) -> None:
        state["active"] += 1
        state["max"] = max(state["max"], state["active"])
        await fake.release.wait()
        state["active"] -= 1

    stalled = [asyncio.create_task(caido_api.run_replay(client, replay)) for _ in range(3)]
    await asyncio.sleep(0.05)
    assert "/ok-1" in await asyncio.wait_for(_view(client, "1"), timeout=5)
    fake.release.set()
    await asyncio.gather(*stalled)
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
