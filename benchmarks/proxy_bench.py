"""How exact, fast and robust the recording proxy is.

    python -m benchmarks.proxy_bench

Compares a direct connection, mitmproxy, which records nothing, and amberowl's own
proxy (containers/proxy), which records everything. Everything runs in one container of
the sandbox image without a network (the target is in there too), and no model is
asked, so it costs nothing. Run it before and after a change to the proxy and compare
the two tables. It needs Go to build the proxy.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import hashlib
import json
import multiprocessing
import os
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


ROOT = Path(__file__).resolve().parent.parent
TARGET, PLAIN_TARGET, PROXY = 9443, 9080, 8080
# mitmproxy as it comes, but with several processes on one port.
PLAIN = """
import asyncio, functools, sys
from mitmproxy.tools.main import mitmdump
asyncio.start_server = functools.partial(asyncio.start_server, reuse_port=True)
mitmdump(sys.argv[1:])
"""

# --- the target ---------------------------------------------------------------------


def _certificate(folder: Path) -> tuple[str, str]:
    key, certificate = str(folder / "key.pem"), str(folder / "cert.pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            key,
            "-out",
            certificate,
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    return certificate, key


def _serve(files: tuple[str, str]) -> None:
    """Small answers for the load, and some that try to hurt a recording proxy."""
    packer = zlib.compressobj(9, zlib.DEFLATED, 31)
    bomb = b"".join(packer.compress(bytes(1 << 20)) for _ in range(512)) + packer.flush()

    async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError, asyncio.IncompleteReadError, ssl.SSLError):
            while True:
                path = (await reader.readuntil(b"\r\n\r\n")).split(b" ")[1]
                if path == b"/bomb":
                    head = b"Content-Encoding: gzip\r\nContent-Length: %d" % len(bomb)
                    writer.write(b"HTTP/1.1 200 OK\r\n" + head + b"\r\n\r\n" + bomb)
                elif path == b"/stream":
                    writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    while True:
                        writer.write(b"6\r\nevent\n\r\n")
                        await writer.drain()
                        await asyncio.sleep(0.05)
                elif path == b"/large":
                    size = 100 << 20
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size)
                    for _ in range(100):
                        writer.write(bytes(1 << 20))
                        await writer.drain()
                else:
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2048\r\n\r\n" + b"x" * 2048)
                await writer.drain()
        writer.close()

    async def main() -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*files)
        for port, tls in ((TARGET, context), (PLAIN_TARGET, None)):
            await asyncio.start_server(
                answer, "127.0.0.1", port, ssl=tls, reuse_port=True, backlog=1024
            )
        await asyncio.Event().wait()

    asyncio.run(main())


# --- clients ------------------------------------------------------------------------


def _connect(port: int, proxy: int | None) -> ssl.SSLSocket:
    plain = socket.create_connection(("127.0.0.1", proxy or port), 10)
    if proxy:
        plain.sendall(b"CONNECT localhost:%d HTTP/1.1\r\nHost: localhost:%d\r\n\r\n" % (port, port))
        if b" 200 " not in plain.recv(4096):
            raise OSError("the proxy refused the connection")
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context.wrap_socket(plain, server_hostname="localhost")


def _get(path: str, proxy: int | None) -> tuple[float, int]:
    """Seconds until the first byte of the body, and how many bytes came within 3 s."""
    begun = time.monotonic()
    with _connect(TARGET, proxy) as connection:
        connection.settimeout(3)
        connection.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        first, size = 0.0, 0
        with contextlib.suppress(TimeoutError):
            while data := connection.recv(1 << 20):
                first = first or time.monotonic() - begun
                size += len(data)
                if time.monotonic() - begun > 3:
                    break
    return first, size


def _load_worker(
    proxy: int | None, keep: bool, tls: bool, seconds: float, workers: int, out: object
) -> None:
    done, failed, times = 0, 0, []
    end = time.monotonic() + seconds
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    target = TARGET if tls else PLAIN_TARGET
    prefix = b"http://localhost:%d" % target if proxy and not tls else b""

    async def client(number: int) -> None:
        nonlocal done, failed
        writer = None
        count = 0
        while time.monotonic() < end:
            begun = time.monotonic()
            count += 1
            try:
                async with asyncio.timeout(10):
                    if writer is None:
                        reader, writer = await asyncio.open_connection("127.0.0.1", proxy or target)
                        if proxy and tls:
                            writer.write(b"CONNECT localhost:%d HTTP/1.1\r\n\r\n" % target)
                            await reader.readuntil(b"\r\n\r\n")
                        if tls:
                            await writer.start_tls(context, server_hostname="localhost")
                    writer.write(
                        b"GET %s/p%d?q=%d HTTP/1.1\r\nHost: localhost\r\n\r\n"
                        % (prefix, number, count)
                    )
                    await reader.readuntil(b"\r\n\r\n")
                    await reader.readexactly(2048)
                done += 1
                times.append(time.monotonic() - begun)
            except (OSError, asyncio.IncompleteReadError, TimeoutError, ssl.SSLError):
                failed += 1
                if writer:
                    writer.close()
                writer = None
                continue
            if not keep:
                writer.close()
                writer = None

    async def main() -> None:
        await asyncio.gather(*(client(number) for number in range(workers)))

    asyncio.run(main())
    out.put((done, failed, times))  # type: ignore[attr-defined]


def _load(proxy: int | None, *, keep: bool, tls: bool = True, seconds: float = 2.5) -> dict:
    out: multiprocessing.Queue = multiprocessing.Queue()
    processes = [
        multiprocessing.Process(target=_load_worker, args=(proxy, keep, tls, seconds, 10, out))
        for _ in range(4)
    ]
    for process in processes:
        process.start()
    found = [out.get(timeout=60) for _ in processes]
    for process in processes:
        process.join()
    times = sorted(value for _, _, part in found for value in part)
    done = sum(part[0] for part in found)
    return {
        "per_second": round(done / seconds),
        "p99_ms": round(times[len(times) * 99 // 100] * 1000, 1) if times else None,
        "requests": done,
        "failed": sum(part[1] for part in found),
    }


# --- exactness ----------------------------------------------------------------------

_HOST = b"Host: localhost\r\n"


def _raw(
    path: bytes = b"/",
    extra: bytes = b"",
    method: bytes = b"GET",
    body: bytes = b"",
    host: bytes = _HOST,
) -> bytes:
    head = method + b" " + path + b" HTTP/1.1\r\n" + host + b"User-Agent: t\r\nAccept: */*\r\n"
    return head + extra + b"\r\n" + body


_CHUNKED = b"Transfer-Encoding: chunked\r\n"
ODD_REQUESTS = {
    "plain": _raw(b"/a?b=1"),
    "header case and order": _raw(extra=b"x-LoWer: 1\r\nX-UPPER: 2\r\na-first: 3\r\n"),
    "duplicate headers": _raw(extra=b"X-D: 1\r\nX-O: 0\r\nX-D: 2\r\n"),
    "header spaces": _raw(extra=b"X-S:   v  \r\n"),
    "empty header": _raw(extra=b"X-E:\r\n"),
    "encoded path": _raw(b"/a%2fb%2F%2e%2e/%41"),
    "dot segments": _raw(b"/a/../b/./c"),
    "double slashes": _raw(b"//a//b"),
    "bad escape, semicolon": _raw(b"/?a=%zz&b=1;c={x}|"),
    "raw bytes in path": _raw(b"/\xff\xc3\xa9"),
    "own method": _raw(method=b"FOO"),
    "other Host": _raw(host=b"Host: evil.test\r\n"),
    "two Hosts": _raw(host=_HOST + b"Host: evil.test\r\n"),
    "GET with body": _raw(extra=b"Content-Length: 5\r\n", body=b"hello"),
    "chunk extension": _raw(method=b"POST", extra=_CHUNKED, body=b"5;x=1\r\nhello\r\n0\r\n\r\n"),
    "CL and TE": _raw(
        method=b"POST",
        extra=b"Content-Length: 4\r\n" + _CHUNKED,
        body=b"5\r\nhello\r\n0\r\n\r\n",
    ),
    "odd TE": _raw(
        method=b"POST",
        extra=b"Transfer-Encoding: xchunked\r\nContent-Length: 5\r\n",
        body=b"hello",
    ),
    "space before colon": _raw(extra=b"X-B : 1\r\n"),
    "hop-by-hop": _raw(extra=b"Connection: close, X-Foo\r\nX-Foo: 1\r\nTE: trailers\r\n"),
}


def _changed(proxy: int | None, files: tuple[str, str] | None) -> list[str]:
    """The odd requests the target gets differently; without ``files`` over plain HTTP."""
    with ThreadPoolExecutor(5) as pool:
        seen = pool.map(lambda raw: _seen_by_target(raw, proxy, files), ODD_REQUESTS.values())
        return [
            name for (name, raw), got in zip(ODD_REQUESTS.items(), seen, strict=True) if got != raw
        ]


def _seen_by_target(raw: bytes, proxy: int | None, files: tuple[str, str] | None) -> bytes:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if files:
        context.load_cert_chain(*files)
    seen = bytearray()
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(1)

        def take() -> None:
            with contextlib.suppress(OSError):
                plain, _ = server.accept()
                with context.wrap_socket(plain, server_side=True) if files else plain as connection:
                    connection.settimeout(0.3)
                    with contextlib.suppress(OSError):
                        while data := connection.recv(65536):
                            seen.extend(data)
                    connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

        thread = threading.Thread(target=take)
        thread.start()
        port = server.getsockname()[1]
        if files:
            sent = raw
        else:
            method, _, rest = raw.partition(b" ")
            sent = method + (b" http://localhost:%d" % port if proxy else b" ") + rest
        with (
            contextlib.suppress(OSError),
            _connect(port, proxy)
            if files
            else socket.create_connection(("127.0.0.1", proxy or port), 10) as connection,
        ):
            connection.settimeout(3)
            connection.sendall(sent)
            connection.recv(300)
        thread.join()
    return bytes(seen)


# --- other protocols -----------------------------------------------------------------


def _websocket_echo(proxy: int) -> bytes:
    """What comes back for a WebSocket message sent through the proxy."""
    with socket.create_server(("127.0.0.1", 0)) as server:

        def echo() -> None:
            connection, _ = server.accept()
            with connection:
                key = connection.recv(4096).partition(b"Sec-WebSocket-Key: ")[2][:24]
                digest = hashlib.sha1(
                    key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11", usedforsecurity=False
                ).digest()
                connection.sendall(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                    b"Connection: Upgrade\r\nSec-WebSocket-Accept: "
                    + base64.b64encode(digest)
                    + b"\r\n\r\n"
                )
                frame = connection.recv(4096)
                mask, masked = frame[2:6], frame[6:]
                text = bytes(byte ^ mask[at % 4] for at, byte in enumerate(masked))
                connection.sendall(bytes([0x81, len(text)]) + text)
                connection.recv(1)

        threading.Thread(target=echo, daemon=True).start()
        with socket.create_connection(("127.0.0.1", proxy), 5) as connection:
            connection.sendall(
                b"GET http://localhost:%d/socket HTTP/1.1\r\nHost: localhost\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                b"Sec-WebSocket-Key: %s\r\n\r\n"
                % (server.getsockname()[1], base64.b64encode(os.urandom(16)))
            )
            connection.recv(4096)
            connection.sendall(b"\x81\x85\0\0\0\0hello")
            return connection.recv(100)[2:]


def _http2_answer(proxy: int, files: tuple[str, str] | None, *options: str) -> str:
    """The answer of a target that only speaks HTTP/2, as one for gRPC does, to curl."""
    from h2.config import H2Configuration  # noqa: PLC0415  # comes with mitmproxy
    from h2.connection import H2Connection  # noqa: PLC0415
    from h2.events import StreamEnded  # noqa: PLC0415

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if files:
        context.load_cert_chain(*files)
        context.set_alpn_protocols(["h2"])
    with socket.create_server(("127.0.0.1", 0)) as server:

        def answer() -> None:
            plain, _ = server.accept()
            with context.wrap_socket(plain, server_side=True) if files else plain as connection:
                speaker = H2Connection(H2Configuration(client_side=False))
                speaker.initiate_connection()
                connection.sendall(speaker.data_to_send())
                while data := connection.recv(65536):
                    for event in speaker.receive_data(data):
                        if isinstance(event, StreamEnded):
                            speaker.send_headers(event.stream_id, [(":status", "200")])
                            speaker.send_data(event.stream_id, b"over http2", end_stream=True)
                    connection.sendall(speaker.data_to_send())

        threading.Thread(target=answer, daemon=True).start()
        address = f"{'https' if files else 'http'}://localhost:{server.getsockname()[1]}/http2"
        command = ["curl", "-sk", "-m", "5", *options]
        command += ["-p", "-x", f"http://127.0.0.1:{proxy}", address]
        return subprocess.run(command, capture_output=True, text=True, check=False).stdout


# --- the proxies --------------------------------------------------------------------


@contextlib.contextmanager
def _proxy(kind: str, processes: int, folder: Path) -> Iterator[list[subprocess.Popen]]:
    if kind == "amberowl":
        command = ["/built/amberowl-proxy", "-listen", f"127.0.0.1:{PROXY}"]
        command += ["-history", str(folder / "history.db"), "-ca", str(folder)]
    else:
        command = [sys.executable, "-c", PLAIN, "-q", "--listen-host", "127.0.0.1"]
        command += ["-p", str(PROXY), "--ssl-insecure", "--set", f"confdir={folder}"]
    running = []
    try:
        for number in range(processes):
            log = (folder / f"{kind}-{number}.log").open("wb")
            running.append(subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log))
            # The first one makes the certificate authority all of them use.
            _wait_until(
                lambda number=number: _listening(PROXY) > number, f"{kind} did not start", folder
            )
        yield running
    finally:
        for process in running:
            process.send_signal(signal.SIGINT)
        for process in running:
            process.wait(15)


def _listening(port: int) -> int:
    """How many sockets listen on ``port``."""
    lines = Path("/proc/net/tcp").read_text().splitlines()[1:]
    return sum(
        line.split()[1].endswith(f":{port:04X}") and line.split()[3] == "0A" for line in lines
    )


def _wait_until(ready: Callable[[], bool], problem: str, folder: Path) -> None:
    end = time.monotonic() + 20
    while not ready():
        if time.monotonic() > end:
            logs = "\n".join(path.read_text()[-800:] for path in folder.glob("*.log"))
            raise SystemExit(f"{problem}\n{logs}")
        time.sleep(0.05)


def _recorded(folder: Path, sql: str, *values: bytes) -> int:
    with contextlib.closing(sqlite3.connect(folder / "history.db")) as history:
        return int(history.execute(sql, values).fetchone()[0] or 0)


def _memory(process: subprocess.Popen) -> int:
    status = Path(f"/proc/{process.pid}/status").read_text()
    return int(status.partition("VmHWM:")[2].split()[0]) // 1024


def _robustness(folder: Path, files: tuple[str, str]) -> dict[str, bool]:
    """What a hostile or endless answer and a crash do to the proxy."""
    found = {}
    with _proxy("amberowl", 1, folder) as [process]:
        _get("/", PROXY)
        before = _memory(process)
        first, _ = _get("/stream", PROXY)
        found["an endless stream arrives at once"] = 0 < first < 1
        _, size = _get("/large", PROXY)
        found["a large download arrives whole"] = size > 100 << 20
        found["it takes less than 60 MB of memory"] = _memory(process) - before < 60
        _get("/bomb", PROXY)
        _wait_until(
            lambda: _recorded(folder, "SELECT count(*) FROM exchanges WHERE path = '/bomb'") == 1,
            "the bomb was not recorded",
            folder,
        )
        largest = _recorded(folder, "SELECT max(response_length) FROM exchanges")
        found["a compressed bomb of 512 MB is cut"] = largest < 2 << 20
        found["and takes less than 60 MB as well"] = _memory(process) - before < 60
        with _connect(TARGET, PROXY) as connection:
            head = b"POST /early HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n"
            connection.sendall(head)
            connection.recv(1000)  # the target answers without waiting for the body
            time.sleep(0.2)
            connection.sendall(b"hello")
            time.sleep(0.2)
        echoed = _websocket_echo(PROXY)
        over_http2 = {
            name: _http2_answer(PROXY, files if tls else None, *options)
            for name, tls, options in (
                ("a target with nothing but HTTP/2 answers a plain curl", True, ()),
                ("and one that speaks HTTP/2 without TLS", False, ("--http2-prior-knowledge",)),
            )
        }
        waiting = _connect(TARGET, PROXY)
        waiting.sendall(b"GET /stream?open HTTP/1.1\r\nHost: localhost\r\n\r\n")
        waiting.recv(1000)
    waiting.close()
    early = "SELECT count(*) FROM exchanges WHERE path = '/early' AND substr(request_raw, -5) = ?"
    found["an early answer does not cost the request body"] = (
        _recorded(folder, early, b"hello") == 1
    )
    still_open = "SELECT count(*) FROM exchanges WHERE query = 'open' AND status = 200"
    found["an unfinished answer is kept at the end"] = _recorded(folder, still_open) == 1
    messages = "SELECT count(*) FROM exchanges WHERE protocol = 'websocket'"
    found["WebSocket messages arrive and are recorded"] = (
        echoed == b"hello" and _recorded(folder, messages) == 2
    )
    found |= {name: answered == "over http2" for name, answered in over_http2.items()}
    http2 = "SELECT count(*) FROM exchanges WHERE protocol = 'http2' AND status = 200"
    found["both are recorded"] = _recorded(folder, http2) == len(over_http2)
    with _proxy("amberowl", 1, folder) as [process]:
        threading.Timer(1, process.kill).start()
        _load(PROXY, keep=True, seconds=2)
    with contextlib.closing(sqlite3.connect(folder / "history.db")) as history:
        whole = history.execute("PRAGMA integrity_check").fetchone()[0]
    found["the history survives a crash"] = whole == "ok"
    return found


# --- the run ------------------------------------------------------------------------


def _measure(name: str, kind: str, processes: int, files: tuple[str, str]) -> dict:
    with tempfile.TemporaryDirectory() as made:
        folder = Path(made)
        proxy = None if kind == "direct" else PROXY
        around = _proxy(kind, processes, folder) if proxy else contextlib.nullcontext()
        with around:
            warm = _load(proxy, keep=True, seconds=0.5)
            reused = _load(proxy, keep=True)
            new = _load(proxy, keep=False)
            plain = _load(proxy, keep=False, tls=False)
            changed = _changed(proxy, files)
            changed_plain = _changed(proxy, None)
        result = {"name": name, "reused": reused, "new": new, "plain": plain}
        result |= {"changed": changed, "changed_plain": changed_plain}
        if kind == "amberowl":
            sql = "SELECT count(*) FROM exchanges WHERE path GLOB '/p[0-9]*'"
            stored = _recorded(folder, sql)
            result["lost"] = sum(part["requests"] for part in (warm, reused, new, plain)) - stored
        return result


def _inside() -> None:
    os.environ.pop("https_proxy", None)
    with tempfile.TemporaryDirectory() as made:
        files = _certificate(Path(made))
        servers = [multiprocessing.Process(target=_serve, args=(files,)) for _ in range(3)]
        for server in servers:
            server.daemon = True
            server.start()
        _wait_until(
            lambda: _listening(TARGET) + _listening(PLAIN_TARGET) == 2 * len(servers),
            "the target did not start",
            Path(made),
        )
        results = [
            _measure(name, kind, processes, files)
            for name, kind, processes in (
                ("direct", "direct", 0),
                ("mitmproxy x4", "plain", 4),
                ("amberowl", "amberowl", 1),
            )
        ]
        with tempfile.TemporaryDirectory() as folder:
            robust = _robustness(Path(folder), files)
    print(json.dumps({"results": results, "robust": robust}))


def _build(image: str, folder: Path) -> None:
    asked = ["docker", "image", "inspect", "-f", "{{.Architecture}}", image]
    arch = subprocess.run(asked, capture_output=True, text=True, check=True).stdout.strip()
    subprocess.run(
        ["go", "build", "-trimpath", "-o", str(folder / "amberowl-proxy"), "."],
        cwd=ROOT / "containers" / "proxy",
        env={**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": arch},
        check=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", help="sandbox image (default: the one amberowl uses)")
    parser.add_argument("--json", action="store_true", help="print the raw numbers")
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.inside:
        _inside()
        return
    image = options.image
    if not image:
        from strix.runtime.sandbox_image import DEFAULT_IMAGE  # noqa: PLC0415

        image = DEFAULT_IMAGE
    with tempfile.TemporaryDirectory() as built:
        _build(image, Path(built))
        command = ["docker", "run", "--rm", "--network", "none", "-w", "/bench"]
        command += ["-v", f"{ROOT}:/bench:ro", "-v", f"{built}:/built:ro"]
        command += ["-e", "PYTHONDONTWRITEBYTECODE=1", "--entrypoint", "/usr/bin/python3"]
        command += [image, "-m", "benchmarks.proxy_bench", "--inside"]
        done = subprocess.run(command, stdout=subprocess.PIPE, text=True, check=False)
    if done.returncode:
        sys.exit(done.stdout or done.returncode)
    found = json.loads(done.stdout.splitlines()[-1])
    if options.json:
        print(json.dumps(found, indent=1))
        return
    print(f"{'':18}{'unchanged':>16}{'new connections/s':>22}{'reused/s':>14}{'failed':>8}")
    print(f"{'':18}{'https':>8}{'http':>8}{'https':>11}{'http':>11}{'https':>14}")
    for row in found["results"]:
        exact, exact_plain = (
            f"{len(ODD_REQUESTS) - len(row[kind])}/{len(ODD_REQUESTS)}"
            for kind in ("changed", "changed_plain")
        )
        loads = [row["new"], row["plain"], row["reused"]]
        new, plain, reused = (load["per_second"] for load in loads)
        row["failed"] = sum(load["failed"] for load in loads)
        print(
            f"{row['name']:18}{exact:>8}{exact_plain:>8}{new:>11}{plain:>11}{reused:>14}"
            f"{row['failed']:>8}"
        )
    for row in found["results"][1:]:
        print(f"\nChanged by {row['name']}: {', '.join(row['changed']) or 'nothing'}")
        only_plain = set(row["changed_plain"]) - set(row["changed"])
        print(f"and over plain HTTP: {', '.join(sorted(only_plain)) or 'nothing more'}")
    # A failed request may be stored as well and would hide a lost one.
    recorder = [row for row in found["results"] if "lost" in row]
    complete = not any(row["lost"] or row["failed"] for row in recorder)
    found["robust"]["every request under load is in the history"] = complete
    print()
    for check, good in found["robust"].items():
        print(f"{'yes' if good else 'NO ':4}{check}")
    sys.exit(not all(found["robust"].values()))


if __name__ == "__main__":
    main()
