"""mitmproxy, writing a scan's traffic into the history.

    python3 -m strix.tools.proxy.recorder HISTORY_FILE [options of mitmdump]

It runs inside the sandbox, in several mitmproxy processes that share one port and
one history file. Bodies pass through as they arrive and are only copied, up to a
limit, so a large download or an endless stream costs neither time nor memory.

A recorded head is what was sent. A chunked request body is kept as one chunk, so the
request can be sent again. A response body is without chunk framing and compression,
so that it can be read and searched. Headers sent after a body, such as the status of
gRPC, stand with the others. Each WebSocket message is an entry. An exchange is
recorded when it ends, or when the client leaves or the proxy stops.

Only the standard library is used besides mitmproxy, which the host does not have.
"""

# The host cannot resolve what only the sandbox has.
# pyright: reportMissingImports=false, reportUnknownVariableType=false
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import functools
import logging
import queue
import sys
import threading
import zlib
from concurrent.futures import Future
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.tools.proxy.history_store import Answer, HistoryStore, Recording


if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

# Odd headers are part of the tests, so nothing is checked on the way.
_OPTIONS = ("validate_inbound_headers=false", "connection_strategy=lazy")
_BODY_LIMIT = 1024 * 1024
_WAITING = 50  # finished exchanges the writer has not stored yet
_STOP_SECONDS = 10.0
_MAX_PARTS = 100


class _Copy:
    """Passes a body on and keeps its beginning."""

    def __init__(self) -> None:
        self._kept = bytearray()
        self.cut = False

    def __call__(self, data: bytes) -> bytes:
        room = _BODY_LIMIT - len(self._kept)
        self.cut = self.cut or len(data) > room
        self._kept += data[:room]
        return data

    def __bytes__(self) -> bytes:
        return bytes(self._kept)


class Recorder:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._waiting: queue.Queue[Callable[[], Recording] | None] = queue.Queue(_WAITING)
        self._writer: threading.Thread | None = None
        self._open: dict[str, Any] = {}

    # --- mitmproxy's events ---

    def load(self, _loader: Any) -> None:
        opened: Future[None] = Future()
        self._writer = threading.Thread(target=self._write, args=(opened,), daemon=True)
        self._writer.start()
        opened.result()  # a proxy that cannot record must not start

    def tls_start_client(self, tls_start: Any) -> None:
        # HTTP/2 loses the case of headers, so only a client that can do nothing else, such
        # as one for gRPC, gets it. mitmproxy then offers the target the same.
        client = tls_start.conn
        only_http2 = list(client.alpn_offers) == [b"h2"]
        tls_start.ssl_conn.get_app_data()["http2"] = only_http2
        if not only_http2:
            client.alpn_offers = [offer for offer in client.alpn_offers if offer != b"h2"]

    def requestheaders(self, flow: Any) -> None:
        self._open[flow.id] = flow
        flow.request.stream = flow.metadata["request_copy"] = _Copy()

    def request(self, flow: Any) -> None:
        if flow.metadata.get("answered"):
            self._finish(flow)

    def responseheaders(self, flow: Any) -> None:
        flow.response.stream = flow.metadata["response_copy"] = _Copy()

    def response(self, flow: Any) -> None:
        # A target can answer before it has the whole request. The rest still belongs to it.
        flow.metadata["answered"] = True
        if flow.request.timestamp_end is not None:
            self._finish(flow)

    def error(self, flow: Any) -> None:
        self._finish(flow, str(flow.error.msg))

    def websocket_message(self, flow: Any) -> None:
        # Taken out, or mitmproxy would keep every message until the connection ends.
        message = flow.websocket.messages.pop()
        self._waiting.put(functools.partial(message_recording, flow, message))

    def client_disconnected(self, client: Any) -> None:
        for flow in [flow for flow in self._open.values() if flow.client_conn.id == client.id]:
            self._finish(flow, "the client left before the exchange ended")

    def done(self) -> None:
        for flow in list(self._open.values()):
            self._finish(flow, "the proxy stopped before the exchange ended")
        if self._writer is not None:
            self._waiting.put(None)
            self._writer.join(_STOP_SECONDS)

    # --- recording ---

    def _finish(self, flow: Any, error: str | None = None) -> None:
        if self._open.pop(flow.id, None) is not None:
            # Waits when the writer is behind: slower traffic is better than lost traffic.
            self._waiting.put(functools.partial(recording, flow, error))

    def _write(self, opened: Future[None]) -> None:
        try:
            store = HistoryStore(self._path)
        except BaseException as exc:  # noqa: BLE001
            opened.set_exception(exc)
            return
        opened.set_result(None)
        with store:
            running = True
            while running:
                finished = [self._waiting.get()]
                with contextlib.suppress(queue.Empty):
                    while len(finished) < _WAITING:
                        finished.append(self._waiting.get_nowait())
                running = finished[-1] is not None
                self._store(store, [entry for entry in finished if entry is not None])

    def _store(self, store: HistoryStore, finished: list[Callable[[], Recording]]) -> None:
        # Nothing here may end the thread, or the proxy would wait for it forever.
        entries = []
        for read in finished:
            try:
                entries.append(read())
            except Exception:
                logger.exception("Could not read an exchange")
        try:
            with store.together():
                for entry in entries:
                    try:
                        store.record(entry)
                    except Exception:
                        logger.exception("Could not record a request to %s", entry.host)
        except Exception:
            logger.exception("Could not record %d requests", len(entries))


def recording(flow: Any, error: str | None) -> Recording:
    """What mitmproxy knows about a finished exchange, as an entry of the history."""
    request, response = flow.request, flow.response
    # Without a body there was no copy: the target could not be reached, for example.
    body: _Copy = flow.metadata.get("request_copy") or _Copy()
    path, _, query = request.data.path.decode(errors="backslashreplace").partition("?")
    first_line = (request.data.method, request.data.path, request.data.http_version)
    # HTTP/2 names the host outside the headers.
    http2 = request.data.http_version == b"HTTP/2.0"
    host = request.data.authority if http2 else b""
    notes = [error] if error else []
    if body.cut:
        notes.append(f"only the first {_BODY_LIMIT} bytes of the request body were recorded")
    answer = None
    if response is not None:
        answer, note = _answer(flow)
        notes += [note] if note else []
    return Recording(
        created_at=request.timestamp_start,
        source="proxy",
        host=request.host,
        port=request.port,
        is_tls=request.scheme == "https",
        method=request.data.method.decode(errors="backslashreplace"),
        path=path,
        query=query,
        raw=_head(first_line, request, host) + _framed(request, bytes(body)),
        answer=answer,
        error="; ".join(notes) or None,
        protocol="http2" if http2 else "http1",
    )


def message_recording(flow: Any, message: Any) -> Recording:
    """One WebSocket message: a request without a head, or an answer without a request."""
    content = message.content[:_BODY_LIMIT]
    cut = len(message.content) > _BODY_LIMIT
    return dataclasses.replace(
        recording(flow, f"only the first {_BODY_LIMIT} bytes were recorded" if cut else None),
        created_at=message.timestamp,
        method="WEBSOCKET",
        protocol="websocket",
        raw=content if message.from_client else b"",
        answer=None
        if message.from_client
        else Answer(flow.response.status_code, content, message.timestamp),
    )


def _answer(flow: Any) -> tuple[Answer, str]:
    request, response = flow.request, flow.response
    copy: _Copy = flow.metadata.get("response_copy") or _Copy()
    body, whole = _unpacked(bytes(copy), response.headers.get("content-encoding", ""))
    note = ""
    if copy.cut or not whole:
        note = "only the beginning of the response body was recorded"
    status = str(response.status_code).encode()
    head = _head((response.data.http_version, status, response.data.reason), response)
    sent = request.timestamp_end or request.timestamp_start
    return Answer(
        status=response.status_code,
        raw=head + body,
        received_at=response.timestamp_end or response.timestamp_start,
        roundtrip_ms=max(0, round((response.timestamp_start - sent) * 1000)),
    ), note


def _framed(request: Any, body: bytes) -> bytes:
    encodings = request.headers.get("transfer-encoding", "").lower().split(",")
    if encodings[-1].strip() != "chunked":
        return body
    return (b"%x\r\n%s\r\n" % (len(body), body) if body else b"") + b"0\r\n\r\n"


def _head(first_line: tuple[bytes, ...], message: Any, host: bytes = b"") -> bytes:
    lines = [b" ".join(first_line)]
    if host and "host" not in message.headers:
        lines.append(b"host: " + host)
    trailers = message.trailers.fields if message.trailers else ()
    lines += [name + b": " + value for name, value in (*message.headers.fields, *trailers)]
    return b"\r\n".join(lines) + b"\r\n\r\n"


def _unpacked(body: bytes, encoding: str) -> tuple[bytes, bool]:
    """``body`` without compression, and whether that is all of it.

    A few kilobytes can unpack to gigabytes, so the result has a limit as well. What
    cannot be unpacked stays as it is.
    """
    encoding = encoding.strip().lower()
    try:
        if encoding in {"gzip", "x-gzip", "deflate"}:
            return _inflated(body)
        if encoding == "br":
            import brotli

            unpacker = brotli.Decompressor()
            found = unpacker.process(body, output_buffer_limit=_BODY_LIMIT)
            return found[:_BODY_LIMIT], unpacker.is_finished() and len(found) <= _BODY_LIMIT
        if encoding == "zstd":
            import zstandard

            with zstandard.ZstdDecompressor().stream_reader(
                body, read_across_frames=True
            ) as reader:
                found = reader.read(_BODY_LIMIT + 1)
            return found[:_BODY_LIMIT], len(found) <= _BODY_LIMIT
    except Exception:  # noqa: BLE001  # each library has errors of its own
        logger.debug("Could not unpack a %s body", encoding)
    return body, True


def _inflated(body: bytes) -> tuple[bytes, bool]:
    found, whole = b"", False
    # A body can be several packed parts in a row. Many tiny ones would only cost time.
    for _ in range(_MAX_PARTS):
        room = _BODY_LIMIT - len(found)
        try:
            unpacker = zlib.decompressobj(47)  # gzip or zlib, whichever its head says
            part = unpacker.decompress(body, room)
        except zlib.error:
            if found:
                return found, False
            unpacker = zlib.decompressobj(-15)  # "deflate" without any head
            part = unpacker.decompress(body, room)
        found += part
        body = unpacker.unused_data
        whole = unpacker.eof and not body
        if whole or not unpacker.eof or len(found) >= _BODY_LIMIT:
            break
    return found, whole


def main() -> None:
    from mitmproxy.tools import cmdline, dump
    from mitmproxy.tools.main import run

    def master(options: Any) -> Any:
        made = dump.DumpMaster(options)
        # Not with "-s": mitmproxy loads such a script when it already takes connections,
        # and the first requests would be missing.
        made.addons.add(Recorder(Path(sys.argv[1])))
        return made

    # Lets several processes listen on one port; mitmproxy has no option for it.
    asyncio.start_server = functools.partial(asyncio.start_server, reuse_port=True)
    options = [part for option in _OPTIONS for part in ("--set", option)]
    run(master, cmdline.mitmdump, [*options, *sys.argv[2:]], None)


if __name__ == "__main__":
    main()
