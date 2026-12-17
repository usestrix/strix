#!/usr/bin/env python3
"""Send one request many times at the same instant, to test race conditions.

Placed in every sandbox as /workspace/.strix/race/race.py (see strix/core/race.py).
It runs on its own there: standard library only, plus the ``h2`` package when the
interpreter has it.

usage:
  python3 race.py --url https://app.example.com --request req.txt -n 10
  python3 race.py --url https://app.example.com --method POST --path /api/redeem \\
      -H 'Content-Type: application/json' --cookie 'session=...' --data '{"code": "X"}'

Modes:
  h2    single-packet attack: one HTTP/2 connection, every request held back by its
        final frame, then all final frames in one TCP packet. The tightest timing.
  h1    last-byte sync: one connection per request, each held back by its final
        byte, then all final bytes sent back to back.
  auto  h2 when an https server agrees to it and the h2 package is available,
        else h1. Cleartext HTTP/2 (h2c) only with --mode h2.

``{{n}}`` in a request is replaced by the request's index (0, 1, ...). Give
``--request`` more than once to race different requests, for example the same
action as two accounts; the files are used in turn. Placeholders such as
``{{secret:...}}`` are only filled in on the command line, never inside a file,
so pass credentials with -H or --cookie.

These requests go straight to the target, not through the proxy. Different
responses are a lead, not proof: check the state afterwards (a second
redemption, a negative balance), and send one request through the proxy to cite.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass
from http.client import HTTPException, HTTPResponse
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit


DEFAULT_REQUESTS = 10
MAX_REQUESTS = 30
TIMEOUT_SECONDS = 15.0
_MAX_BODY_READ = 1_000_000
_DROPPED_HEADERS = frozenset({"content-length", "connection", "transfer-encoding", "keep-alive"})
# Connection-specific headers HTTP/2 forbids (RFC 9113, 8.2.2).
_NOT_IN_H2 = frozenset({"upgrade", "proxy-connection", "te"})
# The sandbox's system python ships h2 (Kali python3-h2); the venv python may not.
SYSTEM_PYTHON = "/usr/bin/python3"
REEXEC_MARKER = "STRIX_RACE_REEXEC"
RUN_LOG_DIR = os.environ.get("STRIX_RACE_LOG_DIR", "/workspace/.strix/race/runs")


@dataclass
class RaceRequest:
    method: str
    path: str
    headers: list[tuple[str, str]]
    body: bytes = b""


@dataclass
class Target:
    scheme: str
    host: str
    port: int

    @property
    def tls(self) -> bool:
        return self.scheme == "https"

    @property
    def authority(self) -> str:
        default = 443 if self.tls else 80
        return self.host if self.port == default else f"{self.host}:{self.port}"


@dataclass
class Result:
    index: int
    status: int | None = None
    length: int = 0
    body_sha1: str = ""
    ms: float = 0.0
    error: str = ""


def have_h2() -> bool:
    return importlib.util.find_spec("h2") is not None


def parse_target(url: str) -> Target:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("--url must be http(s)://host[:port]")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return Target(parts.scheme, parts.hostname, port)


def parse_raw_request(raw: str) -> RaceRequest:
    """A raw HTTP/1.x request as copied from a proxy: request line, headers, body."""
    text = raw.replace("\r\n", "\n")
    head, _, body = text.partition("\n\n")
    lines = [line for line in head.split("\n") if line.strip()]
    if not lines:
        raise ValueError("the request file is empty")
    request_line = lines[0].split()
    if len(request_line) < 2:
        raise ValueError("the first line is not a request line")
    headers: list[tuple[str, str]] = []
    for number, line in enumerate(lines[1:], start=2):
        name, sep, value = line.partition(":")
        if not sep:
            raise ValueError(f"line {number} is not a header line")
        headers.append((name.strip(), value.strip()))
    return RaceRequest(request_line[0].upper(), request_line[1], headers, body.encode())


def with_overrides(request: RaceRequest, headers: list[tuple[str, str]]) -> RaceRequest:
    """Command-line headers replace same-named headers of the request file."""
    names = {name.lower() for name, _ in headers}
    kept = [(n, v) for n, v in request.headers if n.lower() not in names]
    return RaceRequest(request.method, request.path, [*kept, *headers], request.body)


def for_index(request: RaceRequest, index: int) -> RaceRequest:
    """The request with ``{{n}}`` replaced, and Content-Length fitted to the body."""
    mark = "{{n}}"
    number = str(index)
    body = request.body.replace(mark.encode(), number.encode())
    headers = [
        (name, value.replace(mark, number))
        for name, value in request.headers
        if name.lower() not in _DROPPED_HEADERS
    ]
    if body or request.method in {"POST", "PUT", "PATCH"}:
        headers.append(("Content-Length", str(len(body))))
    return RaceRequest(request.method, request.path.replace(mark, number), headers, body)


def _summary_body(data: bytes) -> tuple[int, str]:
    return len(data), hashlib.sha1(data, usedforsecurity=False).hexdigest()[:12]


def _connect(target: Target, alpn: list[str]) -> socket.socket:
    sock = socket.create_connection((target.host, target.port), timeout=TIMEOUT_SECONDS)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if not target.tls:
        return sock
    # Test targets often use self-signed certificates; this checks behaviour, not trust.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(alpn)
    return context.wrap_socket(sock, server_hostname=target.host)


# -- HTTP/1.1 last-byte sync -----------------------------------------------------------


def _h1_bytes(request: RaceRequest, target: Target) -> bytes:
    headers = list(request.headers)
    if "host" not in {name.lower() for name, _ in headers}:
        headers.insert(0, ("Host", target.authority))
    lines = [f"{request.method} {request.path} HTTP/1.1"]
    lines += [f"{name}: {value}" for name, value in headers]
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + request.body


def race_h1(target: Target, requests: list[RaceRequest]) -> list[Result]:
    socks: list[socket.socket] = []
    payloads = [_h1_bytes(r, target) for r in requests]
    try:
        # Warm up: every connection and TLS handshake is done before any request.
        socks.extend(_connect(target, ["http/1.1"]) for _ in payloads)
        for sock, payload in zip(socks, payloads, strict=True):
            sock.sendall(payload[:-1])
        time.sleep(0.1)  # let the server read every held-back request
        start = time.perf_counter()
        for sock, payload in zip(socks, payloads, strict=True):
            sock.sendall(payload[-1:])
        results = [Result(index) for index in range(len(requests))]

        def read(index: int) -> None:
            result = results[index]
            try:
                response = HTTPResponse(socks[index], method=requests[index].method)
                response.begin()
                result.status = response.status
                result.length, result.body_sha1 = _summary_body(response.read(_MAX_BODY_READ))
            except (OSError, ValueError, HTTPException) as exc:
                result.error = type(exc).__name__
            result.ms = round((time.perf_counter() - start) * 1000, 1)

        # Read every response at once, so one slow answer delays no other.
        readers = [threading.Thread(target=read, args=(i,)) for i in range(len(requests))]
        for reader in readers:
            reader.start()
        for reader in readers:
            reader.join()
        return results
    finally:
        for sock in socks:
            sock.close()


# -- HTTP/2 single packet ---------------------------------------------------------------


def _h2_headers(request: RaceRequest, target: Target) -> list[tuple[str, str]]:
    authority = target.authority
    rest: list[tuple[str, str]] = []
    for name, value in request.headers:
        lowered = name.lower()
        if lowered == "host":
            authority = value
        elif lowered not in _DROPPED_HEADERS and lowered not in _NOT_IN_H2:
            rest.append((lowered, value))
    return [
        (":method", request.method),
        (":path", request.path),
        (":scheme", target.scheme),
        (":authority", authority),
        *rest,
    ]


def _h2_warm_up(sock: socket.socket, conn: Any) -> bool:
    """Exchange settings and one ping; False when the peer is not an HTTP/2 server."""
    import h2.events  # noqa: PLC0415
    import h2.exceptions  # noqa: PLC0415

    conn.initiate_connection()
    conn.ping(b"strixrce")
    sock.sendall(conn.data_to_send())
    deadline = time.monotonic() + TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        data = sock.recv(65_536)
        if not data:
            return False
        try:
            events = conn.receive_data(data)
        except h2.exceptions.ProtocolError:
            return False
        sock.sendall(conn.data_to_send())
        if any(isinstance(event, h2.events.PingAckReceived) for event in events):
            return True
    return False


def _h2_collect(
    sock: socket.socket, conn: Any, streams: dict[int, Result], start: float
) -> dict[int, bytearray]:
    """Read responses until every stream ended or the timeout passed."""
    import h2.events  # noqa: PLC0415
    import h2.exceptions  # noqa: PLC0415

    bodies: dict[int, bytearray] = {sid: bytearray() for sid in streams}
    open_streams = set(streams)
    deadline = time.monotonic() + TIMEOUT_SECONDS
    while open_streams and time.monotonic() < deadline:
        try:
            data = sock.recv(65_536)
            events: list[Any] = conn.receive_data(data) if data else []
        except (TimeoutError, h2.exceptions.ProtocolError):
            break  # keep what arrived; the rest is marked below
        if not data:
            break
        for event in events:
            sid = getattr(event, "stream_id", None)
            if sid not in streams:
                continue
            if isinstance(event, h2.events.ResponseReceived):
                status = dict(event.headers or []).get(b":status", b"0")
                streams[sid].status = int(status)
            elif isinstance(event, h2.events.DataReceived):
                if len(bodies[sid]) < _MAX_BODY_READ:
                    bodies[sid] += event.data or b""
                conn.acknowledge_received_data(event.flow_controlled_length or 0, sid)
            elif isinstance(event, (h2.events.StreamEnded, h2.events.StreamReset)):
                streams[sid].ms = round((time.perf_counter() - start) * 1000, 1)
                if isinstance(event, h2.events.StreamReset):
                    streams[sid].error = "stream reset"
                open_streams.discard(sid)
        sock.sendall(conn.data_to_send())
    for sid in open_streams:
        streams[sid].error = "no complete response before the timeout"
    return bodies


def race_h2(target: Target, requests: list[RaceRequest]) -> list[Result] | None:
    """Single-packet attack; ``None`` when the server does not speak HTTP/2."""
    import h2.config  # noqa: PLC0415
    import h2.connection  # noqa: PLC0415

    sock = _connect(target, ["h2", "http/1.1"])
    try:
        if target.tls and getattr(sock, "selected_alpn_protocol", lambda: None)() != "h2":
            return None
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
        try:
            if not _h2_warm_up(sock, conn):
                return None
        except OSError:
            return None  # no HTTP/2 answer at all
        requests = requests[: conn.remote_settings.max_concurrent_streams]
        # Every held-back body must fit one frame and the flow-control windows.
        per_stream = min(conn.max_outbound_frame_size, conn.remote_settings.initial_window_size)
        total = sum(len(r.body) for r in requests)
        if total > conn.outbound_flow_control_window or any(
            len(r.body) > per_stream for r in requests
        ):
            return None

        streams: dict[int, Result] = {}
        finals: list[tuple[int, bytes]] = []
        for index, request in enumerate(requests):
            stream_id = conn.get_next_available_stream_id()
            conn.send_headers(stream_id, _h2_headers(request, target), end_stream=False)
            if len(request.body) > 1:
                conn.send_data(stream_id, request.body[:-1], end_stream=False)
            # A bodyless request ends with an empty DATA frame in the final batch.
            finals.append((stream_id, request.body[-1:]))
            streams[stream_id] = Result(index)
        sock.sendall(conn.data_to_send())
        time.sleep(0.1)

        for stream_id, last in finals:
            conn.send_data(stream_id, last, end_stream=True)
        start = time.perf_counter()
        sock.sendall(conn.data_to_send())  # every final frame in one write

        bodies = _h2_collect(sock, conn, streams, start)
        for sid, result in streams.items():
            result.length, result.body_sha1 = _summary_body(bytes(bodies[sid]))
        return sorted(streams.values(), key=lambda r: r.index)
    finally:
        sock.close()


# -- command line ----------------------------------------------------------------------


def _header_args(args: argparse.Namespace) -> list[tuple[str, str]]:
    headers: list[tuple[str, str]] = []
    for header in cast("list[str]", args.header or []):
        name, sep, value = header.partition(":")
        if not sep or not name.strip():
            raise ValueError("-H needs 'Name: value'")
        headers.append((name.strip(), value.strip()))
    if args.cookie:
        headers.append(("Cookie", args.cookie))
    return headers


def build_requests(args: argparse.Namespace) -> list[RaceRequest]:
    """One template per ``--request`` file, or one from the flags."""
    overrides = _header_args(args)
    if args.request:
        templates = [
            parse_raw_request(Path(path).read_text(encoding="utf-8")) for path in args.request
        ]
    else:
        templates = [RaceRequest(args.method.upper(), args.path, [], (args.data or "").encode())]
    return [with_overrides(t, overrides) for t in templates]


def summarize(results: list[Result], mode: str) -> dict[str, Any]:
    groups: dict[str, list[int]] = {}
    for result in results:
        key = result.error or f"{result.status} len={result.length} sha1={result.body_sha1}"
        groups.setdefault(key, []).append(result.index)
    return {
        "mode": mode,
        "sent": len(results),
        "distinct_responses": len(groups),
        "groups": [{"response": key, "requests": idx} for key, idx in groups.items()],
        "results": [
            {
                "index": r.index,
                "status": r.status,
                "length": r.length,
                "body_sha1": r.body_sha1,
                "ms": r.ms,
                **({"error": r.error} if r.error else {}),
            }
            for r in results
        ],
        "note": (
            "Requests went straight to the target, not through the proxy. Different "
            "responses are a lead, not proof: check the state the requests change, "
            "then send one request through the proxy to cite as evidence."
        ),
    }


def _log_run(summary: dict[str, Any], target: Target) -> str | None:
    """Append the run (no request content) to the run log; returns its path."""
    try:
        log_dir = Path(RUN_LOG_DIR)
        log_dir.mkdir(parents=True, exist_ok=True)
        path = log_dir / (time.strftime("%Y%m%dT%H%M%S") + ".jsonl")
        record = {"target": f"{target.scheme}://{target.authority}", **summary}
        record.pop("note", None)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
    except OSError:
        return None
    return str(path)


def maybe_reexec(mode: str) -> None:
    """Rerun under the system python when only it has the h2 package."""
    if mode == "h1" or have_h2() or os.environ.get(REEXEC_MARKER):
        return
    # A venv python can be the same binary as the system one, so compare nothing
    # but the marker: one re-exec at most.
    if not Path(SYSTEM_PYTHON).exists():
        return
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    env[REEXEC_MARKER] = "1"
    try:
        os.execve(SYSTEM_PYTHON, [SYSTEM_PYTHON, "-I", *sys.argv], env)  # noqa: S606  # nosec B606
    except OSError:
        return  # carry on here; without h2 the run uses HTTP/1.1


def run(args: argparse.Namespace) -> dict[str, Any]:
    if not 2 <= args.n <= MAX_REQUESTS:
        raise ValueError(f"-n must be between 2 and {MAX_REQUESTS}")
    target = parse_target(args.url)
    templates = build_requests(args)
    requests = [for_index(templates[i % len(templates)], i) for i in range(args.n)]
    summary: dict[str, Any] | None = None
    wants_h2 = args.mode == "h2" or (args.mode == "auto" and target.tls)
    if wants_h2 and have_h2():
        results = race_h2(target, requests)
        if results is not None:
            summary = summarize(results, "h2")
            if len(results) < len(requests):
                summary["capped_to"] = len(results)
                summary["note"] = (
                    f"The server allows {len(results)} parallel streams, so only "
                    f"{len(results)} of {len(requests)} were sent. " + summary["note"]
                )
        elif args.mode == "h2":
            raise ValueError(
                "the server did not agree to HTTP/2, or the body is too large for one "
                "HTTP/2 frame; use --mode h1"
            )
    elif args.mode == "h2":
        raise ValueError("HTTP/2 needs the h2 package; use --mode h1")
    if summary is None:
        summary = summarize(race_h1(target, requests), "h1")
    if log_path := _log_run(summary, target):
        summary["log"] = log_path
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--url", required=True, help="scheme, host and port: https://host[:port]")
    parser.add_argument(
        "--request", action="append", help="raw HTTP request file; repeat to race several"
    )
    parser.add_argument("--method", default="GET")
    parser.add_argument("--path", default="/")
    parser.add_argument("-H", "--header", action="append", help="'Name: value', repeatable")
    parser.add_argument("--cookie", help="Cookie header value")
    parser.add_argument("--data", help="request body")
    parser.add_argument(
        "-n", type=int, default=DEFAULT_REQUESTS, help=f"copies to send (2-{MAX_REQUESTS})"
    )
    parser.add_argument("--mode", choices=("auto", "h2", "h1"), default="auto")
    parser.add_argument("--json", action="store_true", help="print the full result as JSON")
    args = parser.parse_args(argv)
    maybe_reexec(args.mode)
    try:
        summary = run(args)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 2
    except Exception as exc:  # noqa: BLE001 - e.g. an h2 protocol error; never echo content
        print(f"ERROR: {type(exc).__name__}")
        return 2
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    print(
        f"mode {summary['mode']}: {summary['sent']} requests released together, "
        f"{summary['distinct_responses']} distinct response(s)"
    )
    for group in summary["groups"]:
        print(f"  {len(group['requests'])}x {group['response']}  (requests {group['requests']})")
    print(summary["note"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
