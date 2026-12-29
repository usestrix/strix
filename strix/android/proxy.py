"""Loopback-only HTTP/HTTPS intercepting proxy for Android network capture."""

from __future__ import annotations

import contextlib
import fnmatch
import gzip
import hashlib
import ipaddress
import json
import re
import select
import shlex
import socket
import socketserver
import ssl
import subprocess
import threading
import time
import zlib
from collections import deque
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


if TYPE_CHECKING:
    from io import BufferedIOBase
    from pathlib import Path

    from strix.android.device import AndroidDevice


MAX_CAPTURED_EXCHANGES = 500
MAX_CAPTURED_BODY_BYTES = 256 * 1024
MAX_HEADER_BYTES = 64 * 1024
SOCKET_TIMEOUT_S = 30.0
_READ_CHUNK_BYTES = 16384
_UPSTREAM_HOST_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "keep-alive",
        "te",
        "trailers",
        "upgrade",
    }
)


def validate_upstream_proxy(value: str | None) -> str | None:
    """Validate an optional ``host:port`` upstream HTTP proxy target."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if cleaned.startswith("http://"):
        cleaned = cleaned.removeprefix("http://").rstrip("/")
    host, sep, port_str = cleaned.rpartition(":")
    if not sep or not _UPSTREAM_HOST_RE.fullmatch(host) or not port_str.isdigit():
        raise ValueError(f"upstream_proxy must be 'host:port', got {value!r}")
    port = int(port_str)
    if not 0 < port < 65536:
        raise ValueError(f"upstream_proxy port out of range: {port}")
    return f"{host}:{port}"


def _parse_upstream(upstream: str | None) -> tuple[str, int] | None:
    validated = validate_upstream_proxy(upstream)
    if validated is None:
        return None
    host, _, port_str = validated.rpartition(":")
    return host, int(port_str)


def android_cert_hash(cert: x509.Certificate) -> str:
    """Return Android's ``<subject_hash_old>`` filename prefix for a CA certificate."""
    digest = hashlib.md5(cert.subject.public_bytes(), usedforsecurity=False).digest()
    return f"{int.from_bytes(digest[:4], 'little'):08x}"


class ProxyCA:
    """Per-scan disposable Root CA that mints cached leaf certs for MITM."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory / "proxy"
        self.certs_dir = self.directory / "certs"
        self.certs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.Lock()
        self._contexts: dict[str, ssl.SSLContext] = {}

        self._ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        now = datetime.now(UTC)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Strix Android Capture"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Strix Disposable Capture CA"),
            ]
        )
        self._ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(self._ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self._ca_key.public_key()),
                critical=False,
            )
            .sign(self._ca_key, hashes.SHA256())
        )
        self.ca_hash = android_cert_hash(self._ca_cert)
        self.ca_cert_path = self.directory / "ca.pem"
        self.ca_cert_path.write_bytes(self._ca_cert.public_bytes(serialization.Encoding.PEM))
        self.ca_cert_path.chmod(0o644)

        self._leaf_key_path = self.directory / "leaf-key.pem"
        self._leaf_key_path.write_bytes(
            self._leaf_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self._leaf_key_path.chmod(0o600)

    def _mint_leaf_cert(self, host: str) -> Path:
        now = datetime.now(UTC)
        clean_host = host.strip("[]")
        san: x509.GeneralName
        try:
            san = x509.IPAddress(ipaddress.ip_address(clean_host))
        except ValueError:
            san = x509.DNSName(clean_host)

        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, clean_host[:64])]))
            .issuer_name(self._ca_cert.subject)
            .public_key(self._leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(self._ca_key, hashes.SHA256())
        )
        digest = hashlib.sha256(clean_host.encode("utf-8")).hexdigest()[:24]
        cert_path = self.certs_dir / f"{digest}.pem"
        cert_path.write_bytes(
            cert.public_bytes(serialization.Encoding.PEM)
            + self._ca_cert.public_bytes(serialization.Encoding.PEM)
        )
        return cert_path

    def server_context_for(self, host: str) -> ssl.SSLContext:
        key = host.lower().strip("[]")
        with self._lock:
            existing = self._contexts.get(key)
            if existing is not None:
                return existing
            cert_path = self._mint_leaf_cert(key)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(self._leaf_key_path))
            self._contexts[key] = ctx
            return ctx


def _read_http_head(reader: BufferedIOBase) -> tuple[bytes, bytes, list[tuple[str, str]]] | None:
    """Read an HTTP/1.x start line and header block until ``\\r\\n\\r\\n``."""
    start_line = reader.readline(MAX_HEADER_BYTES + 1)
    if not start_line:
        return None
    if len(start_line) > MAX_HEADER_BYTES:
        raise ValueError("HTTP start line exceeds limit")

    raw_parts = [start_line]
    total = len(start_line)
    headers: list[tuple[str, str]] = []
    while True:
        line = reader.readline(MAX_HEADER_BYTES + 1)
        if not line:
            break
        raw_parts.append(line)
        total += len(line)
        if total > MAX_HEADER_BYTES:
            raise ValueError("HTTP headers exceed limit")
        if line in {b"\r\n", b"\n"}:
            break
        decoded = line.decode("iso-8859-1").rstrip("\r\n")
        if ":" in decoded:
            name, value = decoded.split(":", 1)
            headers.append((name.strip(), value.strip()))
    return b"".join(raw_parts), start_line.rstrip(b"\r\n"), headers


def _header_value(headers: list[tuple[str, str]], name: str) -> str | None:
    target = name.lower()
    for header_name, header_value in headers:
        if header_name.lower() == target:
            return header_value
    return None


def _is_chunked(headers: list[tuple[str, str]]) -> bool:
    return any(
        name.lower() == "transfer-encoding" and "chunked" in value.lower()
        for name, value in headers
    )


def _read_chunked_body(reader: BufferedIOBase) -> tuple[bytes, bytes, int]:
    wire = bytearray()
    payload = bytearray()
    total_payload = 0
    while True:
        size_line = reader.readline(MAX_HEADER_BYTES)
        if not size_line:
            break
        wire.extend(size_line)
        size_token = size_line.split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError:
            break
        if chunk_size == 0:
            while True:
                trailer = reader.readline(MAX_HEADER_BYTES)
                if not trailer:
                    break
                wire.extend(trailer)
                if trailer in {b"\r\n", b"\n"}:
                    break
            break
        remaining = chunk_size
        while remaining > 0:
            chunk = reader.read(min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                return bytes(wire), bytes(payload), total_payload
            wire.extend(chunk)
            total_payload += len(chunk)
            if len(payload) < MAX_CAPTURED_BODY_BYTES:
                payload.extend(chunk[: MAX_CAPTURED_BODY_BYTES - len(payload)])
            remaining -= len(chunk)
        crlf = reader.readline(4)
        wire.extend(crlf)
    return bytes(wire), bytes(payload), total_payload


def _read_fixed_body(reader: BufferedIOBase, length: int) -> tuple[bytes, bytes, int]:
    wire = bytearray()
    payload = bytearray()
    remaining = length
    while remaining > 0:
        chunk = reader.read(min(remaining, _READ_CHUNK_BYTES))
        if not chunk:
            break
        wire.extend(chunk)
        if len(payload) < MAX_CAPTURED_BODY_BYTES:
            payload.extend(chunk[: MAX_CAPTURED_BODY_BYTES - len(payload)])
        remaining -= len(chunk)
    return bytes(wire), bytes(payload), len(wire)


def _read_eof_body(reader: BufferedIOBase) -> tuple[bytes, bytes, int]:
    wire = bytearray()
    payload = bytearray()
    while True:
        chunk = reader.read(_READ_CHUNK_BYTES)
        if not chunk:
            break
        wire.extend(chunk)
        if len(payload) < MAX_CAPTURED_BODY_BYTES:
            payload.extend(chunk[: MAX_CAPTURED_BODY_BYTES - len(payload)])
    return bytes(wire), bytes(payload), len(wire)


def _read_http_body(
    reader: BufferedIOBase,
    headers: list[tuple[str, str]],
    *,
    method: str = "",
    status: int = 0,
    read_until_eof: bool = False,
) -> tuple[bytes, bytes, int]:
    """Read an HTTP/1.x body; return ``(wire_bytes, captured_payload, payload_len)``."""
    if method.upper() == "HEAD" or (100 <= status < 200) or status in {204, 304}:
        return b"", b"", 0
    if _is_chunked(headers):
        return _read_chunked_body(reader)
    content_length = _header_value(headers, "content-length")
    if content_length is not None:
        try:
            length = max(0, int(content_length))
        except ValueError:
            length = 0
        return _read_fixed_body(reader, length)
    if read_until_eof:
        return _read_eof_body(reader)
    return b"", b"", 0


def _decode_body_preview(payload: bytes, headers: list[tuple[str, str]]) -> str:
    if not payload:
        return ""
    encoding = (_header_value(headers, "content-encoding") or "").lower()
    decoded = payload
    with contextlib.suppress(OSError, zlib.error):
        if "gzip" in encoding:
            decoded = gzip.decompress(payload)
        elif "deflate" in encoding:
            decoded = zlib.decompress(payload)
    return decoded[:MAX_CAPTURED_BODY_BYTES].decode("utf-8", errors="replace")


def _serialize_request(
    method: str, target: str, version: str, headers: list[tuple[str, str]], body_wire: bytes
) -> bytes:
    lines = [f"{method} {target} {version}\r\n"]
    lines.extend(
        f"{name}: {value}\r\n" for name, value in headers if name.lower() not in _HOP_BY_HOP_HEADERS
    )
    lines.append("\r\n")
    return "".join(lines).encode("iso-8859-1") + body_wire


def _parse_status_code(start_line: bytes) -> int:
    parts = start_line.decode("iso-8859-1").split(" ", 2)
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0


def _parse_connect_authority(target: str) -> tuple[str, int]:
    if target.startswith("["):
        host, _, port_str = target[1:].partition("]:")
    else:
        host, _, port_str = target.rpartition(":")
    if not host:
        host, port_str = target, "443"
    port = int(port_str) if port_str.isdigit() else 443
    return host, port


def _connection_closes(headers: list[tuple[str, str]], start_line: bytes) -> bool:
    conn = (_header_value(headers, "connection") or "").lower()
    if "close" in conn:
        return True
    if "keep-alive" in conn:
        return False
    return b"HTTP/1.0" in start_line


def _negotiate_upstream_connect(sock: socket.socket, host: str, port: int) -> None:
    req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode("ascii")
    sock.sendall(req)
    reader = sock.makefile("rb")
    try:
        head = _read_http_head(reader)
    finally:
        reader.close()
    if head is None or _parse_status_code(head[1]) != 200:
        raise ValueError(f"Upstream proxy rejected CONNECT to {host}:{port}")


def _open_upstream_tcp(
    host: str, port: int, upstream_proxy: tuple[str, int] | None, *, connect_tunnel: bool
) -> socket.socket:
    if upstream_proxy is None:
        return socket.create_connection((host, port), timeout=SOCKET_TIMEOUT_S)
    sock = socket.create_connection(upstream_proxy, timeout=SOCKET_TIMEOUT_S)
    if not connect_tunnel:
        return sock
    try:
        _negotiate_upstream_connect(sock, host, port)
    except BaseException:
        sock.close()
        raise
    return sock


def _relay_bidirectional(left: socket.socket, right: socket.socket) -> None:
    sockets = [left, right]
    while True:
        readable, _, errored = select.select(sockets, [], sockets, SOCKET_TIMEOUT_S)
        if errored or not readable:
            return
        for source in readable:
            dest = right if source is left else left
            try:
                data = source.recv(_READ_CHUNK_BYTES)
            except OSError:
                return
            if not data:
                return
            try:
                dest.sendall(data)
            except OSError:
                return


class _ThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class CaptureProxy:
    """Thread-safe loopback HTTP/HTTPS intercepting proxy with JSONL evidence logging."""

    def __init__(
        self,
        directory: Path,
        *,
        mitm: bool = True,
        passthrough_hosts: tuple[str, ...] = (),
        upstream_proxy: str | None = None,
        verify_upstream_tls: bool = False,
    ) -> None:
        self.directory = directory
        self.log_path = directory / "proxy-traffic.jsonl"
        self.ca = ProxyCA(directory)
        self.mitm = mitm
        self.passthrough_hosts = tuple(h.strip().lower() for h in passthrough_hosts if h.strip())
        self.upstream_proxy = _parse_upstream(upstream_proxy)
        self.verify_upstream_tls = verify_upstream_tls

        self._lock = threading.Lock()
        self._next_id = 0
        self._exchanges: deque[dict[str, Any]] = deque(maxlen=MAX_CAPTURED_EXCHANGES)
        self._by_id: dict[str, dict[str, Any]] = {}
        self._server: _ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise ValueError("Capture proxy is not running")
        return int(self._server.server_address[1])

    def should_passthrough(self, host: str) -> bool:
        if not self.mitm:
            return True
        lowered = host.lower().strip("[]")
        return any(
            fnmatch.fnmatchcase(lowered, pattern) or lowered == pattern
            for pattern in self.passthrough_hosts
        )

    def _upstream_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if not self.verify_upstream_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def record_exchange(self, entry: dict[str, Any]) -> None:
        with self._lock:
            self._next_id += 1
            request_id = str(self._next_id)
            record = {"id": request_id, "timestamp": datetime.now(UTC).isoformat(), **entry}
            if len(self._exchanges) == MAX_CAPTURED_EXCHANGES:
                evicted = self._exchanges[0]
                self._by_id.pop(str(evicted["id"]), None)
            self._exchanges.append(record)
            self._by_id[request_id] = record
            with contextlib.suppress(OSError), self.log_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(record, default=str) + "\n")

    def start(self) -> int:
        if self._server is not None:
            return self.port
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.settimeout(SOCKET_TIMEOUT_S)
                with contextlib.suppress(OSError, ssl.SSLError, ValueError):
                    proxy._handle_client(self.request)

        self._server = _ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=10)
        self._server = None
        self._thread = None

    def _handle_client(self, client_sock: socket.socket) -> None:
        reader = client_sock.makefile("rb")
        try:
            head = _read_http_head(reader)
            if head is None:
                return
            _raw_head, start_line, headers = head
            parts = start_line.decode("iso-8859-1").split(" ", 2)
            if len(parts) < 3:
                return
            method, target, version = parts
            if method.upper() == "CONNECT":
                host, port = _parse_connect_authority(target)
                self._handle_connect(client_sock, host, port)
                return
            self._handle_plain_http(client_sock, reader, method, target, version, headers)
        finally:
            with contextlib.suppress(OSError):
                reader.close()

    def _handle_plain_http(
        self,
        client_sock: socket.socket,
        reader: BufferedIOBase,
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
    ) -> None:
        parsed = urlsplit(target)
        host = parsed.hostname or (_header_value(headers, "host") or "").split(":", 1)[0]
        if not host:
            return
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        url = target if parsed.scheme else f"http://{host}:{port}{path}"

        req_wire, req_payload, req_size = _read_http_body(reader, headers, method=method)
        upstream_target = url if self.upstream_proxy is not None else path
        wire_request = _serialize_request(method, upstream_target, version, headers, req_wire)

        started = time.monotonic()
        with _open_upstream_tcp(host, port, self.upstream_proxy, connect_tunnel=False) as upstream:
            upstream.settimeout(SOCKET_TIMEOUT_S)
            upstream.sendall(wire_request)
            up_reader = upstream.makefile("rb")
            try:
                resp_head = _read_http_head(up_reader)
                if resp_head is None:
                    return
                resp_raw_head, resp_start, resp_headers = resp_head
                status = _parse_status_code(resp_start)
                resp_wire, resp_payload, resp_size = _read_http_body(
                    up_reader,
                    resp_headers,
                    method=method,
                    status=status,
                    read_until_eof=True,
                )
            finally:
                with contextlib.suppress(OSError):
                    up_reader.close()
        duration_ms = round((time.monotonic() - started) * 1000, 1)
        self.record_exchange(
            {
                "tls": False,
                "mitm": False,
                "method": method.upper(),
                "url": url,
                "host": host,
                "port": port,
                "path": path,
                "status_code": status,
                "request_headers": [list(item) for item in headers],
                "request_body": _decode_body_preview(req_payload, headers),
                "request_size": req_size,
                "response_headers": [list(item) for item in resp_headers],
                "response_body": _decode_body_preview(resp_payload, resp_headers),
                "response_size": resp_size,
                "duration_ms": duration_ms,
            }
        )
        client_sock.sendall(resp_raw_head + resp_wire)

    def _handle_connect(self, client_sock: socket.socket, host: str, port: int) -> None:
        if self.should_passthrough(host):
            started = time.monotonic()
            with _open_upstream_tcp(
                host, port, self.upstream_proxy, connect_tunnel=True
            ) as upstream:
                upstream.settimeout(SOCKET_TIMEOUT_S)
                client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                _relay_bidirectional(client_sock, upstream)
            self.record_exchange(
                {
                    "tls": True,
                    "mitm": False,
                    "method": "CONNECT",
                    "url": f"https://{host}:{port}",
                    "host": host,
                    "port": port,
                    "path": "",
                    "status_code": 200,
                    "request_headers": [],
                    "request_body": "",
                    "request_size": 0,
                    "response_headers": [],
                    "response_body": "",
                    "response_size": 0,
                    "duration_ms": round((time.monotonic() - started) * 1000, 1),
                }
            )
            return

        raw_upstream = _open_upstream_tcp(host, port, self.upstream_proxy, connect_tunnel=True)
        try:
            raw_upstream.settimeout(SOCKET_TIMEOUT_S)
            upstream_tls = self._upstream_ssl_context().wrap_socket(
                raw_upstream, server_hostname=host.strip("[]")
            )
        except BaseException:
            raw_upstream.close()
            raise

        with upstream_tls:
            client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            server_ctx = self.ca.server_context_for(host)
            with server_ctx.wrap_socket(client_sock, server_side=True) as client_tls:
                self._serve_mitm_tunnel(client_tls, upstream_tls, host, port)

    def _serve_mitm_tunnel(
        self,
        client_tls: ssl.SSLSocket,
        upstream_tls: ssl.SSLSocket,
        host: str,
        port: int,
    ) -> None:
        client_reader = client_tls.makefile("rb")
        upstream_reader = upstream_tls.makefile("rb")
        try:
            while True:
                head = _read_http_head(client_reader)
                if head is None:
                    return
                _raw_head, start_line, headers = head
                parts = start_line.decode("iso-8859-1").split(" ", 2)
                if len(parts) < 3:
                    return
                method, target, version = parts
                req_wire, req_payload, req_size = _read_http_body(
                    client_reader, headers, method=method
                )
                wire_request = _serialize_request(method, target, version, headers, req_wire)

                started = time.monotonic()
                upstream_tls.sendall(wire_request)
                resp_head = _read_http_head(upstream_reader)
                if resp_head is None:
                    return
                resp_raw_head, resp_start, resp_headers = resp_head
                status = _parse_status_code(resp_start)
                closes = _connection_closes(resp_headers, resp_start) or _connection_closes(
                    headers, start_line
                )
                resp_wire, resp_payload, resp_size = _read_http_body(
                    upstream_reader,
                    resp_headers,
                    method=method,
                    status=status,
                    read_until_eof=closes,
                )
                duration_ms = round((time.monotonic() - started) * 1000, 1)
                port_suffix = "" if port == 443 else f":{port}"
                path = target if target.startswith("/") else f"/{target}"
                self.record_exchange(
                    {
                        "tls": True,
                        "mitm": True,
                        "method": method.upper(),
                        "url": f"https://{host}{port_suffix}{path}",
                        "host": host,
                        "port": port,
                        "path": path,
                        "status_code": status,
                        "request_headers": [list(item) for item in headers],
                        "request_body": _decode_body_preview(req_payload, headers),
                        "request_size": req_size,
                        "response_headers": [list(item) for item in resp_headers],
                        "response_body": _decode_body_preview(resp_payload, resp_headers),
                        "response_size": resp_size,
                        "duration_ms": duration_ms,
                    }
                )
                client_tls.sendall(resp_raw_head + resp_wire)
                if closes:
                    return
        finally:
            with contextlib.suppress(OSError):
                client_reader.close()
            with contextlib.suppress(OSError):
                upstream_reader.close()

    def list_requests(
        self,
        *,
        host: str | None = None,
        path: str | None = None,
        method: str | None = None,
        status: int | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        host_filter = host.strip().lower() if host else None
        path_filter = path.strip().lower() if path else None
        method_filter = method.strip().upper() if method else None
        with self._lock:
            snapshot = list(reversed(self._exchanges))
        matches: list[dict[str, Any]] = []
        for entry in snapshot:
            if host_filter and host_filter not in str(entry["host"]).lower():
                continue
            if path_filter and path_filter not in str(entry["path"]).lower():
                continue
            if method_filter and str(entry["method"]).upper() != method_filter:
                continue
            if status is not None and int(entry["status_code"]) != status:
                continue
            matches.append(
                {
                    "id": entry["id"],
                    "timestamp": entry["timestamp"],
                    "method": entry["method"],
                    "url": entry["url"],
                    "host": entry["host"],
                    "status_code": entry["status_code"],
                    "tls": entry["tls"],
                    "mitm": entry["mitm"],
                    "request_size": entry["request_size"],
                    "response_size": entry["response_size"],
                    "duration_ms": entry["duration_ms"],
                }
            )
            if len(matches) >= limit:
                break
        return matches

    def view_request(self, request_id: str) -> dict[str, Any]:
        key = request_id.strip()
        with self._lock:
            entry = self._by_id.get(key)
            if entry is None:
                raise ValueError(f"Unknown proxy request id {request_id!r}")
            return {**entry, "evidence_path": str(self.log_path)}


def install_ca_on_device(device: AndroidDevice, ca: ProxyCA) -> dict[str, Any]:
    """Install the disposable session CA into Android's system and APEX Conscrypt trust stores."""
    device_ca_tmp = "/data/local/tmp/strix-ca.pem"
    cert_name = f"{ca.ca_hash}.0"
    device.adb("push", str(ca.ca_cert_path), device_ca_tmp, timeout=30)
    script = (
        f"STAGE=/data/local/tmp/strix-cacerts; CERT={shlex.quote(cert_name)}; "
        'mkdir -p "$STAGE" && '
        "if [ -d /apex/com.android.conscrypt/cacerts ]; then "
        '  cp -f /apex/com.android.conscrypt/cacerts/* "$STAGE/" 2>/dev/null || true; '
        "else "
        '  cp -f /system/etc/security/cacerts/* "$STAGE/" 2>/dev/null || true; '
        "fi && "
        f'cp -f {shlex.quote(device_ca_tmp)} "$STAGE/$CERT" && '
        'chmod 0755 "$STAGE" && chmod 0644 "$STAGE/$CERT" && '
        'chown 0:0 "$STAGE/$CERT" 2>/dev/null || true; '
        'chcon u:object_r:system_file:s0 "$STAGE/$CERT" 2>/dev/null || true; '
        "STORES=''; "
        'if [ ! -f "/system/etc/security/cacerts/$CERT" ]; then '
        '  mount --bind "$STAGE" /system/etc/security/cacerts && STORES="$STORES system"; '
        'else STORES="$STORES system"; fi; '
        "if [ -d /apex/com.android.conscrypt/cacerts ]; then "
        '  if [ ! -f "/apex/com.android.conscrypt/cacerts/$CERT" ]; then '
        '    mount --bind "$STAGE" /apex/com.android.conscrypt/cacerts '
        '      && STORES="$STORES conscrypt"; '
        '  else STORES="$STORES conscrypt"; fi; '
        "  if command -v nsenter >/dev/null 2>&1; then "
        "    for zpid in $(pidof zygote64 zygote 2>/dev/null); do "
        "      nsenter --mount=/proc/$zpid/ns/mnt -- "
        '        mount --bind "$STAGE" /apex/com.android.conscrypt/cacerts 2>/dev/null '
        '        && STORES="$STORES zygote:$zpid" || true; '
        "    done; "
        "  fi; "
        "fi; "
        'echo "STORES:$STORES"'
    )
    output = device.adb("shell", script, timeout=30).decode(errors="replace")
    stores: list[str] = []
    for line in output.splitlines():
        if line.startswith("STORES:"):
            stores = line.removeprefix("STORES:").split()
    return {
        "ca_installed": bool(stores),
        "ca_hash": ca.ca_hash,
        "ca_cert_path": str(ca.ca_cert_path),
        "stores": stores,
    }


class ProxyManager:
    """Own one scan's Android MITM capture proxy and ADB reverse/settings wiring."""

    def __init__(self, device: AndroidDevice) -> None:
        self.device = device
        self._proxy: CaptureProxy | None = None
        self._ca_info: dict[str, Any] | None = None

    def start(
        self,
        *,
        install_ca: bool = True,
        mitm: bool = True,
        passthrough_hosts: list[str] | None = None,
    ) -> dict[str, Any]:
        self.device.start()
        hosts = tuple(passthrough_hosts or ())
        if self._proxy is None:
            self._proxy = CaptureProxy(
                self.device.directory,
                mitm=mitm,
                passthrough_hosts=hosts,
                upstream_proxy=self.device.config.upstream_proxy,
            )
            self._proxy.start()
        else:
            self._proxy.mitm = mitm
            self._proxy.passthrough_hosts = tuple(h.strip().lower() for h in hosts if h.strip())

        port = self._proxy.port
        self.device.adb("reverse", f"tcp:{port}", f"tcp:{port}", timeout=15)
        if install_ca and self._ca_info is None:
            self._ca_info = install_ca_on_device(self.device, self._proxy.ca)
        self.device.adb(
            "shell", "settings", "put", "global", "http_proxy", f"127.0.0.1:{port}", timeout=15
        )
        return {
            "proxy_url": f"http://127.0.0.1:{port}",
            "host_port": port,
            "mitm": self._proxy.mitm,
            "passthrough_hosts": list(self._proxy.passthrough_hosts),
            "upstream_proxy": self.device.config.upstream_proxy,
            "evidence_path": str(self._proxy.log_path),
            "ca_installed": bool(self._ca_info and self._ca_info.get("ca_installed")),
            "ca_hash": self._proxy.ca.ca_hash,
            "ca_cert_path": str(self._proxy.ca.ca_cert_path),
            "ca_stores": list((self._ca_info or {}).get("stores", [])),
        }

    def stop(self) -> dict[str, Any]:
        if self._proxy is None:
            return {"stopped": False, "message": "Capture proxy was not running"}
        port = self._proxy.port
        with contextlib.suppress(OSError, ValueError, subprocess.TimeoutExpired):
            self.device.adb("shell", "settings", "put", "global", "http_proxy", ":0", timeout=15)
        with contextlib.suppress(OSError, ValueError, subprocess.TimeoutExpired):
            self.device.adb("reverse", "--remove", f"tcp:{port}", timeout=15)
        self._proxy.stop()
        self._proxy = None
        return {"stopped": True, "port": port}

    def requests(
        self,
        *,
        host: str | None = None,
        path: str | None = None,
        method: str | None = None,
        status: int | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        if self._proxy is None:
            raise ValueError("Start network capture first with android_proxy_start")
        return self._proxy.list_requests(
            host=host, path=path, method=method, status=status, limit=limit
        )

    def view(self, request_id: str) -> dict[str, Any]:
        if self._proxy is None:
            raise ValueError("Start network capture first with android_proxy_start")
        return self._proxy.view_request(request_id)

    def close(self) -> None:
        if self._proxy is not None:
            self.stop()
