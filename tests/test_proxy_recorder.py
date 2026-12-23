"""What the recorder makes of the exchanges mitmproxy hands it."""

from __future__ import annotations

import contextlib
import gzip
import itertools
import sqlite3
import zlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from strix.tools.proxy import recorder
from strix.tools.proxy.history_store import HistoryStore
from strix.tools.proxy.recorder import Recorder, recording


_NUMBERS = itertools.count()


class _Headers(dict[str, str]):
    """Like mitmproxy's: any case finds a header, and ``fields`` has the sent bytes."""

    def __init__(self, *fields: tuple[bytes, bytes]) -> None:
        super().__init__((name.decode().lower(), value.decode()) for name, value in fields)
        self.fields = fields


def _flow(
    *,
    path: bytes = b"/a?b=1",
    request_headers: tuple[tuple[bytes, bytes], ...] = ((b"hOsT", b"shop.test"),),
    request_body: bytes = b"",
    response_headers: tuple[tuple[bytes, bytes], ...] = (),
    response_body: bytes | None = b"hello",
    hooks: Recorder | None = None,
) -> Any:
    """An exchange as mitmproxy streams it: through the hooks, in pieces."""
    flow = SimpleNamespace(metadata={}, response=None, error=None, id=str(next(_NUMBERS)))
    flow.client_conn = SimpleNamespace(id="client")
    flow.request = SimpleNamespace(
        host="shop.test",
        port=443,
        scheme="https",
        timestamp_start=100.0,
        timestamp_end=100.5,
        headers=_Headers(*request_headers),
        trailers=None,
        data=SimpleNamespace(
            method=b"POST", path=path, http_version=b"HTTP/1.1", authority=b"shop.test"
        ),
    )
    hooks = hooks or Recorder(Path("unused"))
    hooks.requestheaders(flow)
    _stream(flow.request, request_body)
    if response_body is not None:
        flow.response = SimpleNamespace(
            status_code=200,
            timestamp_start=100.75,
            timestamp_end=101.0,
            headers=_Headers(*response_headers),
            trailers=None,
            data=SimpleNamespace(reason=b"Fine", http_version=b"HTTP/1.1"),
        )
        hooks.responseheaders(flow)
        _stream(flow.response, response_body)
    return flow


def _stream(message: Any, body: bytes) -> None:
    pieces = [body[at : at + 50_000] for at in range(0, len(body), 50_000)]
    assert b"".join(message.stream(piece) for piece in [*pieces, b""]) == body


def test_an_exchange_is_kept_as_it_was_sent() -> None:
    entry = recording(_flow(request_body=b"x=1", response_headers=((b"X-a", b"1"),)), None)

    assert entry.raw == b"POST /a?b=1 HTTP/1.1\r\nhOsT: shop.test\r\n\r\nx=1"
    assert (entry.path, entry.query, entry.is_tls, entry.error) == ("/a", "b=1", True, None)
    assert entry.answer is not None
    assert entry.answer.raw == b"HTTP/1.1 200 Fine\r\nX-a: 1\r\n\r\nhello"
    assert entry.answer.roundtrip_ms == 250


def test_a_request_without_an_answer_keeps_the_reason() -> None:
    entry = recording(_flow(path=b"/\xff", response_body=None), "refused")

    assert (entry.answer, entry.error, entry.path) == (None, "refused", "/\\xff")
    assert entry.raw.startswith(b"POST /\xff ")


@pytest.mark.parametrize(
    ("body", "sent"), [(b"hello", b"5\r\nhello\r\n0\r\n\r\n"), (b"", b"0\r\n\r\n")]
)
@pytest.mark.parametrize("encoding", [b"chunked", b"gzip, Chunked"])
def test_a_chunked_request_can_be_sent_again(encoding: bytes, body: bytes, sent: bytes) -> None:
    headers = ((b"Transfer-Encoding", encoding),)

    assert recording(_flow(request_headers=headers, request_body=body), None).raw.endswith(
        b"\r\n\r\n" + sent
    )


@pytest.mark.parametrize(
    ("encoding", "packed"),
    [
        (b"gzip", gzip.compress(b"hello")),
        (b" GZIP", gzip.compress(b"hello")),
        (b"deflate", zlib.compress(b"hello")),
        (b"deflate", zlib.compress(b"hello", wbits=-15)),
    ],
)
def test_a_compressed_response_can_be_read(encoding: bytes, packed: bytes) -> None:
    flow = _flow(response_headers=((b"Content-Encoding", encoding),), response_body=packed)
    entry = recording(flow, None)

    assert entry.answer is not None
    assert entry.answer.raw.endswith(b"\r\n\r\nhello")
    assert entry.error is None


def test_a_body_with_a_false_encoding_stays_as_it_is() -> None:
    entry = recording(_flow(response_headers=((b"Content-Encoding", b"gzip"),)), None)

    assert entry.answer is not None
    assert entry.answer.raw.endswith(b"hello")


def test_large_bodies_and_bombs_are_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recorder, "_BODY_LIMIT", 1000)
    bomb = gzip.compress(bytes(1_000_000))
    packed = _flow(response_headers=((b"Content-Encoding", b"gzip"),), response_body=bomb)
    large = _flow(request_body=bytes(200_000), response_body=bytes(200_000))

    for entry in (recording(packed, None), recording(large, None)):
        assert entry.answer is not None
        assert len(entry.answer.raw) < 1200
        assert len(entry.raw) < 1200
        assert "beginning of the response body" in (entry.error or "")
    assert "first 1000 bytes of the request" in (recording(large, None).error or "")


def test_a_body_of_several_parts_is_read_whole() -> None:
    parts = gzip.compress(b"a") + gzip.compress(b"SECRET")
    headers = ((b"Content-Encoding", b"gzip"),)
    entry = recording(_flow(response_headers=headers, response_body=parts), None)
    many = _flow(response_headers=headers, response_body=gzip.compress(b"") * 200)

    assert entry.answer is not None
    assert entry.answer.raw.endswith(b"\r\n\r\naSECRET")
    assert entry.error is None
    assert "beginning of the response body" in (recording(many, None).error or "")


def _recorded(path: Path) -> list[tuple[bytes, str | None]]:
    with contextlib.closing(sqlite3.connect(path)) as history:
        return history.execute("SELECT request_raw, error FROM exchanges ORDER BY id").fetchall()


def test_everything_waiting_is_stored_before_the_end(tmp_path: Path) -> None:
    path = tmp_path / "history.db"
    made = Recorder(path)
    flows = [_flow(hooks=made) for _ in range(130)]
    flows[3].request.timestamp_start = 1e20  # a time that cannot be shown
    flows[4].request.port = 2**70  # nor can SQLite keep this
    del flows[5].request.data
    for flow in flows[:40]:  # all in one batch
        made.response(flow)
    made.load(None)
    for flow in flows[40:]:
        made.response(flow)
    made.done()

    assert len(_recorded(path)) == 127


def test_an_early_answer_waits_for_the_rest_of_the_request(tmp_path: Path) -> None:
    path = tmp_path / "history.db"
    made = Recorder(path)
    made.load(None)
    flow = _flow(hooks=made)
    flow.request.timestamp_end = None
    made.response(flow)
    flow.request.stream(b"late body")
    flow.request.timestamp_end = 102.0
    made.request(flow)
    made.done()

    [(raw, error)] = _recorded(path)
    assert raw.endswith(b"\r\n\r\nlate body")
    assert error is None


def test_unfinished_exchanges_are_kept_once(tmp_path: Path) -> None:
    path = tmp_path / "history.db"
    made = Recorder(path)
    made.load(None)
    left, _stopped = _flow(hooks=made), _flow(hooks=made, response_body=None)
    left.client_conn.id = "gone"
    made.client_disconnected(SimpleNamespace(id="gone"))
    made.response(left)
    made.done()

    errors = [error or "" for _, error in _recorded(path)]
    assert ["client left" in errors[0], "proxy stopped" in errors[1]] == [True, True]
    assert len(errors) == 2


def test_a_proxy_that_cannot_record_does_not_start(tmp_path: Path) -> None:
    with pytest.raises(OSError):  # the kind differs by system
        Recorder(tmp_path / "missing" / "history.db").load(None)


def test_an_http2_exchange_shows_its_host_and_late_headers() -> None:
    flow = _flow(request_headers=((b"accept", b"*/*"),))
    flow.request.data.http_version = b"HTTP/2.0"

    flow.response.trailers = _Headers((b"grpc-status", b"7"))
    entry = recording(flow, None)

    head = b"POST /a?b=1 HTTP/2.0\r\nhost: shop.test\r\naccept: */*\r\n\r\n"
    assert (entry.raw, entry.protocol) == (head, "http2")
    assert entry.answer is not None
    assert b"\r\ngrpc-status: 7\r\n\r\nhello" in entry.answer.raw


@pytest.mark.parametrize(
    ("offered", "left", "http2"),
    [
        ([b"h2"], [b"h2"], True),
        ([b"h2", b"http/1.1"], [b"http/1.1"], False),
        ([], [], False),
    ],
)
def test_only_a_client_without_an_alternative_gets_http2(
    offered: list[bytes], left: list[bytes], http2: bool
) -> None:
    settings = {"http2": True}
    client = SimpleNamespace(alpn_offers=offered)
    connection = SimpleNamespace(get_app_data=lambda: settings)
    Recorder(Path("unused")).tls_start_client(SimpleNamespace(conn=client, ssl_conn=connection))

    assert (client.alpn_offers, settings["http2"]) == (left, http2)


def test_websocket_messages_are_entries_of_their_own(tmp_path: Path) -> None:
    path = tmp_path / "history.db"
    made = Recorder(path)
    made.load(None)
    flow = _flow(hooks=made)
    flow.websocket = SimpleNamespace(messages=[])
    made.response(flow)
    for from_client, content in ((True, b"ping"), (False, b"pong")):
        message = SimpleNamespace(content=content, from_client=from_client, timestamp=200.0)
        flow.websocket.messages.append(message)
        made.websocket_message(flow)
    made.done()

    assert flow.websocket.messages == []  # they must not pile up in memory
    with HistoryStore(path) as store:
        found = store.list_raw_requests("protocol=websocket path=/a", first=10)
        assert len(found) == 2
        assert len(store.list_raw_requests("protocol=websocket request:ping", first=10)) == 1
        assert len(store.list_raw_requests("protocol=websocket response:pong", first=10)) == 1
