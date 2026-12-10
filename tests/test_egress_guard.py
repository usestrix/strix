"""End-to-end tests for the sandbox host-scope proxy.

These drive the real proxy over real sockets: a client connects to the guard,
the guard either dials a real upstream or refuses, and the assertions are on
what the upstream actually received. Nothing here mocks the network.
"""

from __future__ import annotations

import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from strix.core.host_scope import HostScope
from strix.runtime.egress_guard import build_server


_HEAD_LIMIT = 65536


class _Upstream(socketserver.ThreadingTCPServer):
    """A stand-in for Caido: records every request it is asked to forward."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        self.seen: list[bytes] = []
        super().__init__(("127.0.0.1", 0), _UpstreamHandler)

    @property
    def port(self) -> int:
        return int(self.server_address[1])


class _UpstreamHandler(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self) -> None:
        head = self._read_head()
        if head is None:
            return
        cast_server = self.server
        assert isinstance(cast_server, _Upstream)
        cast_server.seen.append(head)
        if head.startswith(b"CONNECT"):
            self.connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            data = self.connection.recv(4096)
            if data:
                self.connection.sendall(b"echo:" + data)
            return
        self.connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")

    def _read_head(self) -> bytes | None:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = self.rfile.readline(_HEAD_LIMIT)
            if not chunk:
                return None
            data += chunk
        return data


@pytest.fixture
def upstream() -> Any:
    server = _Upstream()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def _start_guard(scope: HostScope, upstream_port: int, log_path: Path) -> tuple[Any, int]:
    server = build_server(
        scope,
        listen=("127.0.0.1", 0),
        upstream=("127.0.0.1", upstream_port),
        log_path=log_path,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, int(server.server_address[1])


def _connect(proxy_port: int, authority: str) -> tuple[str, bytes]:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=10) as client:
        client.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = client.recv(4096)
            if not chunk:
                break
            head += chunk
        head_end = head.find(b"\r\n\r\n")
        status = head.split(b"\r\n", 1)[0]
        rest = head[head_end + 4 :] if head_end >= 0 else b""
        if b" 200 " in status:
            client.sendall(b"ping\n")
            rest += client.recv(4096)
        return status.decode(), rest


def _get(proxy_port: int, url: str) -> tuple[str, bytes]:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=10) as client:
        client.sendall(f"GET {url} HTTP/1.1\r\nHost: {url.split('/')[2]}\r\n\r\n".encode())
        data = b""
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            data += chunk
        status, _, rest = data.partition(b"\r\n")
        return status.decode(), rest


def test_in_scope_connect_reaches_the_upstream(upstream: Any, tmp_path: Path) -> None:
    scope = HostScope.parse(["app.acme.test"])
    server, port = _start_guard(scope, upstream.port, tmp_path / "egress.log")
    try:
        status, body = _connect(port, "app.acme.test:443")
        assert "200" in status
        assert body == b"echo:ping\n"
        assert upstream.seen == [
            b"CONNECT app.acme.test:443 HTTP/1.1\r\nHost: app.acme.test:443\r\n\r\n",
        ]
    finally:
        server.shutdown()
        server.server_close()


def test_out_of_scope_connect_is_refused_and_never_dialled(
    upstream: Any,
    tmp_path: Path,
) -> None:
    scope = HostScope.parse(["app.acme.test"])
    log = tmp_path / "egress.log"
    server, port = _start_guard(scope, upstream.port, log)
    try:
        status, body = _connect(port, "evil.example:443")
        assert "403" in status
        assert b"outside this scan's allowed hosts" in body
        assert b"evil.example" in body
        assert upstream.seen == []
        assert "denied evil.example" in log.read_text()
    finally:
        server.shutdown()
        server.server_close()


def test_in_scope_plain_http_request_is_forwarded(upstream: Any, tmp_path: Path) -> None:
    scope = HostScope.parse(["app.acme.test"])
    server, port = _start_guard(scope, upstream.port, tmp_path / "egress.log")
    try:
        status, body = _get(port, "http://app.acme.test/login")
        assert "200" in status
        assert body.endswith(b"hello")
        assert upstream.seen[0].startswith(b"GET http://app.acme.test/login HTTP/1.1")
    finally:
        server.shutdown()
        server.server_close()


def test_out_of_scope_plain_http_request_is_refused(upstream: Any, tmp_path: Path) -> None:
    scope = HostScope.parse(["app.acme.test"])
    server, port = _start_guard(scope, upstream.port, tmp_path / "egress.log")
    try:
        status, body = _get(port, "http://evil.example/steal")
        assert "403" in status
        assert b"outside this scan's allowed hosts" in body
        assert upstream.seen == []
    finally:
        server.shutdown()
        server.server_close()


# Each entry is a spelling a client can put on the wire for the same name or
# address, and whether the guard must let it through when the scope is
# ``app.acme.test`` plus ``10.1.2.3``.
_BYPASS_CORPUS = [
    # The allowed host itself, and the spellings that are the same host.
    ("app.acme.test:443", True),
    ("APP.ACME.TEST:443", True),
    ("app.acme.test.:443", True),
    ("app.acme.test:8443", True),
    ("10.1.2.3:80", True),
    ("[::ffff:10.1.2.3]:80", True),
    # An unbracketed IPv6 authority is ambiguous: "::ffff:10.1.2.3:80" could be
    # that address or that address with a port, and a client that means either
    # brackets it. The guard refuses the ambiguous spelling rather than guess.
    ("::ffff:10.1.2.3:80", False),
    # A different host, and every spelling that must not sneak past the name.
    ("evil.example:443", False),
    ("app.acme.test.evil.example:443", False),
    ("evil.example/app.acme.test:443", False),
    ("app.acme.test@evil.example:443", False),
    ("app.acme.test:443@evil.example", False),
    ("app.acme.tes:443", False),
    ("acme.test:443", False),
    ("10.1.2.4:80", False),
    ("11.1.2.3:80", False),
    ("010.1.2.3:80", False),
    ("10.1.2.3.evil.example:80", False),
]


@pytest.mark.parametrize(("authority", "allowed"), _BYPASS_CORPUS)
def test_connect_bypass_corpus(
    upstream: Any,
    tmp_path: Path,
    authority: str,
    *,
    allowed: bool,
) -> None:
    scope = HostScope.parse(["app.acme.test", "10.1.2.3"])
    server, port = _start_guard(scope, upstream.port, tmp_path / "egress.log")
    try:
        status, _ = _connect(port, authority)
        if allowed:
            assert "200" in status, authority
            assert len(upstream.seen) == 1
        else:
            assert "403" in status, authority
            assert upstream.seen == [], authority
    finally:
        server.shutdown()
        server.server_close()


# An allowlist that names a loopback address must recognise every spelling a
# socket resolves to that address, and an allowlist without it must refuse all
# of them. This is the case a string comparison gets wrong.
_ADDRESS_SPELLINGS = [
    "127.0.0.1",
    "0177.0.0.1",
    "0x7f.0.0.1",
    "127.1",
    "2130706433",
    "[::ffff:127.0.0.1]",
]


@pytest.mark.parametrize("spelling", _ADDRESS_SPELLINGS)
def test_address_spellings_are_judged_as_the_address(
    upstream: Any,
    tmp_path: Path,
    spelling: str,
) -> None:
    allowed = HostScope.parse(["127.0.0.1"])
    denied = HostScope.parse(["app.acme.test"])
    authority = f"{spelling}:443"

    server, port = _start_guard(allowed, upstream.port, tmp_path / "egress.log")
    try:
        status, _ = _connect(port, authority)
        assert "200" in status, authority
    finally:
        server.shutdown()
        server.server_close()

    upstream.seen.clear()
    server, port = _start_guard(denied, upstream.port, tmp_path / "egress.log")
    try:
        status, _ = _connect(port, authority)
        assert "403" in status, authority
        assert upstream.seen == []
    finally:
        server.shutdown()
        server.server_close()


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def test_copied_guard_files_run_as_a_bare_script(upstream: Any, tmp_path: Path) -> None:
    """The artifact that ships is the two copied files, run by python3."""
    source_root = Path(__file__).resolve().parents[1]
    for name in ("strix/core/host_scope.py", "strix/runtime/egress_guard.py"):
        shutil.copy(source_root / name, tmp_path / Path(name).name)

    port = _free_port()
    log = tmp_path / "egress.log"
    process = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
        [
            sys.executable,
            str(tmp_path / "egress_guard.py"),
            "--allow",
            "app.acme.test",
            "--listen-port",
            str(port),
            "--upstream-port",
            str(upstream.port),
            "--log",
            str(log),
        ],
        cwd=tmp_path,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.05)
        else:
            stderr = process.stderr.read().decode() if process.stderr else ""
            pytest.fail(f"guard never listened: {stderr}")

        status, _ = _connect(port, "app.acme.test:443")
        assert "200" in status
        status, _ = _connect(port, "evil.example:443")
        assert "403" in status
        assert "denied evil.example" in log.read_text()
    finally:
        process.terminate()
        process.wait(timeout=10)
