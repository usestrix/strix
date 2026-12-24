"""The helper of the port scan, run as the sandbox runs it, against sockets of this computer."""

from __future__ import annotations

import contextlib
import socket
import subprocess
import sys
import threading
import time
from itertools import pairwise
from typing import TYPE_CHECKING

import pytest

from strix.core.checks.common_ports import COMMON
from strix.core.checks.port_probe import port_probe_files
from strix.core.checks.ports import Scan, read_scan


if TYPE_CHECKING:
    from collections.abc import Generator, Iterator
    from pathlib import Path


pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="the helper runs in the sandbox, and Windows refuses slowly"
)

_RUN = "import runpy, sys; sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0])"


@pytest.fixture
def probe(tmp_path: Path) -> Path:
    file, *_lists = port_probe_files()
    path = tmp_path / "port_probe.py"
    path.write_bytes(file["content"])
    return path


def test_the_agents_get_the_lists_of_common_ports() -> None:
    _probe, short, long = port_probe_files()
    assert short["workspace_path"] == "/workspace/.strix/checks/ports-100.txt"
    assert long["workspace_path"] == "/workspace/.strix/checks/ports-1000.txt"
    asked = [[int(port) for port in file["content"].split(b",")] for file in (short, long)]
    assert asked == [COMMON[100], COMMON[1000]]


def command(probe: Path, asked: list[int], **options: str) -> list[str]:
    settings = {"address": "127.0.0.1", "rate": "200", "parallel": "20", "attempts": "2"}
    settings |= {"greetings": "5", **options}
    address, *limits = settings.values()
    return [sys.executable, str(probe), address, ",".join(map(str, asked)), *limits]


def scan(probe: Path, asked: list[int], **options: str) -> Scan:
    done = subprocess.run(  # noqa: S603
        command(probe, asked, **options), capture_output=True, check=False, text=True, timeout=60
    )
    return read_scan(done.stdout, asked)


@contextlib.contextmanager
def listener(address: str = "127.0.0.1", backlog: int = 50) -> Generator[socket.socket]:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as server:
        server.bind((address, 0))
        server.listen(backlog)
        yield server


def port_of(server: socket.socket) -> int:
    port: int = server.getsockname()[1]
    return port


def _free(address: str = "127.0.0.1") -> int:
    with listener(address) as server:
        return port_of(server)


@pytest.fixture
def closed() -> int:
    return _free()


@pytest.fixture
def silent() -> Iterator[int]:
    """A port that drops what arrives: bound only on macOS, with a full queue on Linux."""
    with contextlib.ExitStack() as stack:
        server = stack.enter_context(socket.socket())
        server.bind(("127.0.0.1", 0))
        if sys.platform != "darwin":
            server.listen(0)
            for _ in range(10):
                waiting = stack.enter_context(socket.socket())
                waiting.settimeout(0)
                waiting.connect_ex(server.getsockname())
            time.sleep(0.2)
        yield port_of(server)


def test_open_closed_and_silent_are_told_apart(probe: Path, closed: int, silent: int) -> None:
    with listener() as server:
        found = scan(probe, [port_of(server), closed, silent])
        assert found.states == {port_of(server): "open", closed: "closed", silent: "filtered"}


def test_a_service_that_speaks_first_is_named(probe: Path) -> None:
    with listener() as quiet, listener() as server:

        def greet() -> None:
            connection, _ = server.accept()
            with connection:
                connection.sendall(b"\x00\x01SSH-2.0-OpenSSH_9.9\r\nmore\r\n")

        thread = threading.Thread(target=greet)
        thread.start()
        found = scan(probe, [port_of(server), port_of(quiet)])
        thread.join(5)
        assert found.greetings == {port_of(server): "SSH-2.0-OpenSSH_9.9"}
        assert found.opened == sorted([port_of(server), port_of(quiet)])


def test_the_rate_is_never_exceeded(probe: Path) -> None:
    with listener() as server:
        arrived: list[float] = []

        def count() -> None:
            for _ in range(20):
                connection, _ = server.accept()
                arrived.append(time.monotonic())
                connection.close()

        thread = threading.Thread(target=count, daemon=True)
        thread.start()
        found = scan(probe, [port_of(server)] * 20, rate="20", greetings="0")
        thread.join(5)
        assert found.opened
        assert len(arrived) == 20
        # 19 pauses of 50 ms.
        assert arrived[-1] - arrived[0] >= 0.9


def test_silent_ports_are_asked_again_within_the_rate(probe: Path, silent: int) -> None:
    script = f"""
import asyncio, sys, time
loop = asyncio.SelectorEventLoop
connect = loop.sock_connect
def noted(*args):
    print(time.monotonic(), file=sys.stderr)
    return connect(*args)
loop.sock_connect = noted
print(time.monotonic(), file=sys.stderr)
{_RUN}
"""
    argv = command(probe, [silent] * 3, rate="2", attempts="2")
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", script, *argv[1:]], capture_output=True, check=True, timeout=60
    )
    times = [float(line) for line in done.stderr.split()]
    # The start and six attempts. The first one waits too: another run may have just ended.
    assert len(times) == 7
    assert min(after - before for before, after in pairwise(times)) >= 0.49
    assert read_scan(done.stdout.decode(), [silent] * 3).states == {silent: "filtered"}


def test_a_stopped_scan_has_no_result(probe: Path, closed: int) -> None:
    with subprocess.Popen(  # noqa: S603
        command(probe, [closed] * 100, rate="5"), stdout=subprocess.PIPE, text=True
    ) as process:
        time.sleep(1)
        process.terminate()
        output, _ = process.communicate(timeout=10)
    assert output == ""
    assert read_scan(output, [closed] * 100).states == {}


def test_a_fault_of_the_sandbox_is_not_a_silent_port(probe: Path, closed: int) -> None:
    script = f"import resource; resource.setrlimit(resource.RLIMIT_NOFILE, (12, 12)); {_RUN}"
    with listener() as server:
        argv = command(probe, [*([port_of(server)] * 50), closed], greetings="50", rate="1000")
        done = subprocess.run(  # noqa: S603
            [sys.executable, "-c", script, *argv[1:]], capture_output=True, check=False, timeout=60
        )
    assert done.returncode != 0
    assert b"Too many open files" in done.stderr
    assert done.stdout == b""


def test_ipv6(probe: Path) -> None:
    with contextlib.ExitStack() as stack:
        try:
            server = stack.enter_context(listener("::1"))
        except OSError:
            pytest.skip("no IPv6 here")
        closed = _free("::1")
        found = scan(probe, [port_of(server), closed], address="::1")
        assert found.states == {port_of(server): "open", closed: "closed"}
