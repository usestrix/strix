"""An enforcing forward proxy for the sandbox's HTTP(S) traffic.

Strix points the sandbox's ``http(s)_proxy`` at the in-container Caido sidecar.
When a host scope is in force, this proxy takes Caido's port and Caido moves
behind it, so every request the agent's tooling makes is checked against the
scope before it leaves: a ``CONNECT`` or absolute-URI request for a host outside
the scope is answered with ``403`` and never dialled, and an in-scope one is
handed to Caido unchanged so proxy capture still works.

The script is copied into the sandbox next to ``host_scope.py`` and started by
:func:`strix.runtime.egress.start_egress_guard`. It is standard library only and
must stay runnable as a bare script.

What this does not cover: a tool that opens its own socket without honouring
``http_proxy`` (``nmap``, ``nc``, a raw ``socket.connect``). Blocking those needs
a kernel-level egress fence, which this script does not install.
"""

from __future__ import annotations

import argparse
import contextlib
import socket
import socketserver
import sys
import threading
from pathlib import Path
from typing import TYPE_CHECKING, cast


if __package__ in (None, ""):
    # Run as a bare script inside the sandbox, next to the copied host_scope.py.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from host_scope import HostScope, HostScopeError  # type: ignore[import-not-found]
else:
    from strix.core.host_scope import HostScope, HostScopeError


if TYPE_CHECKING:
    from collections.abc import Iterable


DEFAULT_LISTEN_HOST = "127.0.0.1"
DEFAULT_LISTEN_PORT = 48080
MAX_HEAD_BYTES = 64 * 1024
SOCKET_TIMEOUT_S = 120
RELAY_CHUNK = 64 * 1024
_LOG_NAME = "strix-egress.log"
_LOG_DIR = Path("/tmp/strix-guard")  # noqa: S108 - fixed, non-user-writable path inside the sandbox


class GuardLog:
    """Append-only denial log, so a blocked request is visible after the fact."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self._lock = threading.Lock()

    def write(self, message: str) -> None:
        line = f"{message}\n"
        with self._lock:
            sys.stderr.write(line)
            sys.stderr.flush()
            if self.path is None:
                return
            try:
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line)
            except OSError:
                # The log is a convenience; losing it must not break the proxy.
                pass


def _split_head(head: bytes) -> tuple[str, list[tuple[str, str]]] | None:
    """Split a request head into its start line and its header pairs."""
    try:
        text = head.decode("iso-8859-1")
    except UnicodeDecodeError:
        return None
    lines = text.split("\r\n")
    if not lines or not lines[0]:
        return None
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        name, separator, value = line.partition(":")
        if not separator:
            return None
        headers.append((name.strip().lower(), value.strip()))
    return lines[0], headers


def _header(headers: Iterable[tuple[str, str]], name: str) -> str | None:
    for key, value in headers:
        if key == name:
            return value
    return None


class ScopeProxy(socketserver.ThreadingTCPServer):
    """One thread per client connection; each request is checked before dialling."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        *,
        scope: HostScope,
        upstream: tuple[str, int],
        log: GuardLog,
    ) -> None:
        self.scope = scope
        self.upstream = upstream
        self.log = log
        super().__init__(address, _ProxyHandler)


class _ProxyHandler(socketserver.StreamRequestHandler):
    timeout = SOCKET_TIMEOUT_S

    def handle(self) -> None:
        proxy = cast("ScopeProxy", self.server)
        head = self._read_head()
        if head is None:
            return
        parsed = _split_head(head)
        if parsed is None:
            self._respond(400, "Bad Request", "Malformed proxy request head.\n")
            return
        start_line, headers = parsed
        parts = start_line.split(" ")
        if len(parts) != 3:
            self._respond(400, "Bad Request", "Malformed proxy request line.\n")
            return
        method, target, version = parts
        if method.upper() == "CONNECT":
            self._tunnel(proxy, target)
        else:
            self._forward(proxy, method=method, target=target, version=version, headers=headers)

    # -- request reading ---------------------------------------------------

    def _read_head(self) -> bytes | None:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = self.rfile.readline(MAX_HEAD_BYTES)
            if not chunk:
                return None
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_HEAD_BYTES:
                self._respond(431, "Request Header Fields Too Large", "Request head too large.\n")
                return None
            if chunk in {b"\r\n", b"\n"}:
                return b"".join(chunks)

    # -- enforcement -------------------------------------------------------

    def _deny(self, proxy: ScopeProxy, target: str) -> None:
        reason = (
            f"strix: {target} is outside this scan's allowed hosts "
            f"({proxy.scope.describe()}). The request was not sent. Use an "
            f"authorized target, or start the scan with a wider --allowed-hosts.\n"
        )
        proxy.log.write(f"denied {target}")
        self._respond(403, "Forbidden", reason)

    def _tunnel(self, proxy: ScopeProxy, authority: str) -> None:
        if not proxy.scope.allows_host(authority):
            self._deny(proxy, authority)
            return
        try:
            upstream = socket.create_connection(proxy.upstream, timeout=SOCKET_TIMEOUT_S)
        except OSError as exc:
            self._respond(502, "Bad Gateway", f"strix: cannot reach the proxy: {exc}\n")
            return
        with upstream:
            upstream.sendall(
                f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"),
            )
            answer = self._read_until_head(upstream)
            if answer is None:
                return
            self.connection.sendall(answer)
            if answer.split(b"\r\n", 1)[0].split(b" ")[1:2] != [b"200"]:
                return
            self._relay_both(self.connection, upstream)

    def _forward(
        self,
        proxy: ScopeProxy,
        *,
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
    ) -> None:
        url_host = self._url_host(target)
        if url_host is None:
            self._respond(
                400,
                "Bad Request",
                "strix: this proxy expects an absolute http:// URL or a CONNECT tunnel.\n",
            )
            return
        if not proxy.scope.allows_host(url_host):
            self._deny(proxy, url_host)
            return
        forwarded = self._forwarded_head(method, target, version, headers)
        body = self._read_body(headers)
        try:
            upstream = socket.create_connection(proxy.upstream, timeout=SOCKET_TIMEOUT_S)
        except OSError as exc:
            self._respond(502, "Bad Gateway", f"strix: cannot reach the proxy: {exc}\n")
            return
        with upstream:
            upstream.sendall(forwarded)
            if body:
                upstream.sendall(body)
            self._relay(upstream, self.connection)

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _url_host(target: str) -> str | None:
        if "://" not in target:
            return None
        scheme, _, remainder = target.partition("://")
        if scheme.lower() not in {"http", "https", "ws", "wss"}:
            return None
        authority = remainder.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        return authority or None

    @staticmethod
    def _forwarded_head(
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
    ) -> bytes:
        kept = [
            (name, value)
            for name, value in headers
            if name not in {"connection", "proxy-connection", "keep-alive"}
        ]
        lines = [f"{method} {target} {version}"]
        lines.extend(f"{name}: {value}" for name, value in kept)
        # The response is read to its end, so the upstream must close it.
        lines.append("Connection: close")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")

    def _read_body(self, headers: list[tuple[str, str]]) -> bytes:
        length_header = _header(headers, "content-length")
        if length_header is not None:
            try:
                length = int(length_header)
            except ValueError:
                return b""
            if 0 < length <= MAX_HEAD_BYTES * 64:
                return self.rfile.read(length)
            return b""
        if (_header(headers, "transfer-encoding") or "").lower() == "chunked":
            return self._read_chunked()
        return b""

    def _read_chunked(self) -> bytes:
        chunks: list[bytes] = []
        while True:
            line = self.rfile.readline(MAX_HEAD_BYTES)
            if not line:
                break
            chunks.append(line)
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                break
            if size == 0:
                trailer = self.rfile.readline(MAX_HEAD_BYTES)
                chunks.append(trailer)
                break
            chunks.append(self.rfile.read(size))
            chunks.append(self.rfile.read(2))
        return b"".join(chunks)

    @staticmethod
    def _read_until_head(sock: socket.socket) -> bytes | None:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                return None
            data += chunk
            if len(data) > MAX_HEAD_BYTES:
                return None
        return data

    def _relay(self, source: socket.socket, destination: socket.socket) -> None:
        """Pump ``source`` to ``destination`` until ``source`` closes."""
        try:
            while True:
                chunk = source.recv(RELAY_CHUNK)
                if not chunk:
                    return
                destination.sendall(chunk)
        except OSError:
            return
        finally:
            with contextlib.suppress(OSError):
                destination.shutdown(socket.SHUT_WR)

    def _relay_both(self, client: socket.socket, upstream: socket.socket) -> None:
        """Relay a tunnel in both directions until either side closes."""
        reverse = threading.Thread(
            target=self._relay,
            args=(upstream, client),
            name="strix-egress-relay",
            daemon=True,
        )
        reverse.start()
        self._relay(client, upstream)
        reverse.join(timeout=5)

    def _respond(self, code: int, phrase: str, message: str) -> None:
        body = message.encode("utf-8")
        head = (
            f"HTTP/1.1 {code} {phrase}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        )
        try:
            self.connection.sendall(head.encode("ascii") + body)
        except OSError:
            return


def build_server(
    scope: HostScope,
    *,
    listen: tuple[str, int],
    upstream: tuple[str, int],
    log_path: Path | None = None,
) -> ScopeProxy:
    """Create the proxy server without serving it (the entrypoint for tests)."""
    return ScopeProxy(listen, scope=scope, upstream=upstream, log=GuardLog(log_path))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Enforce a scan's host scope for sandbox HTTP(S).")
    parser.add_argument("--allow", required=True, help="Comma-separated hosts, addresses, ranges")
    parser.add_argument("--listen-host", default=DEFAULT_LISTEN_HOST)
    parser.add_argument("--listen-port", type=int, default=DEFAULT_LISTEN_PORT)
    parser.add_argument("--upstream-host", default=DEFAULT_LISTEN_HOST)
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--log", default=None)
    args = parser.parse_args(argv)

    try:
        scope = HostScope.parse(args.allow.split(","))
    except HostScopeError as exc:
        sys.stderr.write(f"strix egress guard: {exc}\n")
        return 2
    if not scope:
        sys.stderr.write("strix egress guard: the allowlist is empty, refusing to start\n")
        return 2

    log_path = Path(args.log) if args.log else _LOG_DIR / _LOG_NAME
    server = build_server(
        scope,
        listen=(args.listen_host, args.listen_port),
        upstream=(args.upstream_host, args.upstream_port),
        log_path=log_path,
    )
    sys.stderr.write(
        f"strix egress guard: {args.listen_host}:{args.listen_port} -> "
        f"{args.upstream_host}:{args.upstream_port}, allowing {scope.describe()}\n",
    )
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
