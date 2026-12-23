# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
"""Tests for the shared Caido client lifecycle and proxy call serialization.

Covers the caching + serialization guarantees of ``caido_api.call_with_client``
(the sandbox-imported path) and ``CaidoBackend`` (the host-side path). The
Caido GraphQL transport is not concurrency-safe, so both paths must run one
call at a time against the shared client.
"""

from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import replace
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest
from caido_sdk_client.errors import OperationUserError, OtherUserError
from caido_sdk_client.types import ConnectionInfoInput

from strix.runtime.caido_handle import CaidoBootstrapHandle
from strix.tools.proxy import caido_api, tools
from strix.tools.proxy.backend import ProxyError, ReplayOutcome
from strix.tools.proxy.caido_backend import CaidoBackend
from tests.proxy_fakes import FakeSdkClient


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
    client = FakeSdkClient()
    state = {"active": 0, "max": 0}

    def slow(call: Any) -> Any:
        async def run(*args: Any, **kwargs: Any) -> Any:
            state["active"] += 1
            state["max"] = max(state["max"], state["active"])
            await asyncio.sleep(0.01)
            state["active"] -= 1
            return await call(*args, **kwargs)

        return run

    client.request.get = slow(client.request.get)
    client.graphql.query = slow(client.graphql.query)
    client.scope.list = slow(client.scope.list)
    backend = CaidoBackend(cast("Any", client))
    await asyncio.gather(
        *(backend.get_exchange("1") for _ in range(3)),
        backend.existing_ids(["1", "2"]),
        backend.sitemap(),
        backend.list_scopes(),
    )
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
        cast("Any", _Ctx({"caido_client": CaidoBackend(cast("Any", client))})),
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
            cast("Any", _Ctx({"caido_client": CaidoBackend(cast("Any", client))})),
            ["1042", "1088"],
        )

    assert [variables["id"] for _, variables in graphql.queries] == [
        "1042",
        "1042",
        "1088",
        "1088",
    ]


async def test_a_caido_error_becomes_a_proxy_error_with_the_same_text() -> None:
    client = FakeSdkClient()
    client.error = OperationUserError("bad filter")

    with pytest.raises(ProxyError) as caught:
        await CaidoBackend(cast("Any", client)).list_requests(filter_="nonsense")

    assert str(caught.value) == str(client.error)


async def test_a_caido_error_without_text_still_names_itself() -> None:
    client = FakeSdkClient()
    client.error = OperationUserError("")

    with pytest.raises(ProxyError, match="OperationUserError"):
        await CaidoBackend(cast("Any", client)).list_requests()


@pytest.mark.parametrize("error", [TimeoutError("slow"), RuntimeError("closed")])
async def test_other_errors_come_through_as_they_are(error: Exception) -> None:
    client = FakeSdkClient()
    client.error = error

    with pytest.raises(type(error)) as caught:
        await CaidoBackend(cast("Any", client)).list_requests()

    assert caught.value is error


def test_err_logs_proxy_errors_as_warnings(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING", logger="strix.tools.proxy.tools"):
        tools._err("list_requests", ProxyError(""))

    [record] = caplog.records
    assert record.levelname == "WARNING"


class _FakeCaido:
    """A Caido whose replays finish after ``polls`` looks, answering with ``finished``."""

    def __init__(self, finished: Any, *, polls: int = 0, start: Any = None) -> None:
        self.finished = finished
        self.polls = polls
        self.looks = 0
        self.start = start or {"error": None, "task": {"replayEntry": {"id": "entry-1"}}}
        self.sent: list[dict[str, Any]] = []
        self.graphql = SimpleNamespace(mutation=self._mutation)
        self.replay = SimpleNamespace(
            sessions=SimpleNamespace(create=self._create),
            entries=SimpleNamespace(get=self._get),
        )

    async def _create(self) -> Any:
        return SimpleNamespace(id="session-1")

    async def _mutation(self, _document: str, variables: dict[str, Any]) -> Any:
        self.sent.append(variables)
        self.looks = 0
        return {"startReplayTask": self.start}

    async def _get(self, entry_id: str) -> Any:
        assert entry_id == "entry-1"
        self.looks += 1
        if self.looks <= self.polls:
            return SimpleNamespace(request=None, response=None, error=None)
        return self.finished


def _answer(request_id: int = 42) -> Any:
    return SimpleNamespace(
        request=SimpleNamespace(id=request_id), response=SimpleNamespace(raw=b"x"), error=None
    )


async def _replay(client: Any) -> dict[str, Any]:
    connection = ConnectionInfoInput(host="example.com", port=443, is_tls=True)
    return await caido_api.replay_send_raw(
        client, raw=b"GET / HTTP/1.1\r\n\r\n", connection=connection
    )


@pytest.mark.parametrize("polls", [0, 3])
async def test_a_replay_returns_the_answer_of_fast_and_slow_targets(polls: int) -> None:
    client = _FakeCaido(_answer(), polls=polls)

    replay = await _replay(client)

    assert (replay["status"], replay["error"]) == ("DONE", None)
    assert (replay["session_id"], replay["request_id"]) == ("session-1", "42")
    assert replay["response_raw"] == b"x"
    sent = client.sent[0]
    assert sent["sessionId"] == "session-1"
    assert base64.b64decode(sent["input"]["raw"]) == b"GET / HTTP/1.1\r\n\r\n"
    assert sent["input"]["connection"] == {
        "host": "example.com",
        "port": 443,
        "isTLS": True,
        "SNI": None,
    }


async def test_replays_right_after_each_other_all_get_their_answer() -> None:
    client = _FakeCaido(_answer())

    replays = [await _replay(client) for _ in range(5)]

    assert [replay["status"] for replay in replays] == ["DONE"] * 5


async def test_a_replay_that_cannot_connect_carries_the_cause() -> None:
    failed = SimpleNamespace(
        request=SimpleNamespace(id=7), response=None, error="Connection refused"
    )

    replay = await _replay(_FakeCaido(failed))

    assert (replay["status"], replay["error"]) == ("ERROR", "Connection refused")
    assert (replay["request_id"], replay["response_raw"]) == ("7", None)


async def test_a_replay_without_any_outcome_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(caido_api, "_REPLAY_SEND_TIMEOUT_SECONDS", 0.05)
    never = SimpleNamespace(request=None, response=None, error=None)

    replay = await _replay(_FakeCaido(never))

    assert replay["status"] == "ERROR"
    assert "may have reached the target" in replay["error"]
    assert replay["request_id"] is None


@pytest.mark.parametrize("phase", ["_create", "_mutation", "_get"])
async def test_stopping_a_replay_never_cuts_off_a_caido_call(
    monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    entered = asyncio.Event()
    finished: list[str] = []
    original = getattr(_FakeCaido, phase)

    async def slow(self: _FakeCaido, *args: Any, **kwargs: Any) -> Any:
        entered.set()
        await asyncio.sleep(0.05)
        finished.append(phase)
        return await original(self, *args, **kwargs)

    monkeypatch.setattr(_FakeCaido, phase, slow)
    task = asyncio.create_task(_replay(_FakeCaido(_answer())))
    await entered.wait()
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task
    assert finished == [phase]


async def test_a_deadline_lets_the_running_look_finish(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(caido_api, "_REPLAY_SEND_TIMEOUT_SECONDS", 0.01)
    client = _FakeCaido(_answer())
    fast_get = client.replay.entries.get

    async def slow_get(entry_id: str) -> Any:
        await asyncio.sleep(0.05)
        return await fast_get(entry_id)

    client.replay.entries.get = slow_get

    assert (await _replay(client))["status"] == "DONE"


async def test_a_replay_caido_refuses_to_start_is_an_error() -> None:
    start = {"error": {"__typename": "TaskInProgressUserError"}, "task": None}

    with pytest.raises(OtherUserError, match="TaskInProgressUserError"):
        await _replay(_FakeCaido(None, start=start))


def test_replay_tool_result_carries_the_request_id() -> None:
    replay = ReplayOutcome(
        ok=True, request_id=None, error=None, elapsed_ms=1, response_raw=None, session_id="s"
    )
    assert "request_id" not in json.loads(tools._format_replay_tool_result(replay))
    with_id = json.loads(tools._format_replay_tool_result(replace(replay, request_id="42")))
    assert with_id["request_id"] == "42"


def test_a_failed_replay_says_why() -> None:
    replay = ReplayOutcome(
        ok=False, request_id=None, error="refused", elapsed_ms=1, response_raw=None
    )

    assert json.loads(tools._format_replay_tool_result(replay)) == {
        "success": False,
        "status": "ERROR",
        "session_id": None,
        "elapsed_ms": 1,
        "response": None,
        "error": "refused",
    }
