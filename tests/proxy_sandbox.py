"""The proxy side of the sandbox on this computer: the real programs, no container."""

from __future__ import annotations

import os
import re
import select
import shutil
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

import pytest


if TYPE_CHECKING:
    from collections.abc import Iterator


ROOT = Path(__file__).resolve().parent.parent
_COPY = re.compile(r"^COPY ((?:strix/\S+ )+)/opt/strix-python/(\S*)$", re.MULTILINE)


def build_proxy(folder: Path) -> Path:
    if sys.platform == "win32":
        pytest.skip("the proxy only runs in the sandbox, which is Linux")
    go = shutil.which("go")
    if go is None:
        if os.environ.get("CI"):
            pytest.fail("Go is missing, so nothing here tests the proxy")
        pytest.skip("needs Go")
    program = folder / "amberowl-proxy"
    subprocess.run(  # noqa: S603
        [go, "build", "-o", str(program), "."],
        cwd=ROOT / "containers" / "proxy",
        env={**os.environ, "CGO_ENABLED": "0"},
        check=True,
    )
    return program


def copy_sandbox_modules(folder: Path) -> None:
    """The files that Dockerfile.fork puts into /opt/strix-python, and no others."""
    dockerfile = (ROOT / "containers" / "Dockerfile.fork").read_text(encoding="utf-8")
    copies = _COPY.findall(dockerfile)
    assert copies
    for sources, target in copies:
        for source in sources.split():
            name = target if target.endswith(".py") else target + Path(source).name
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / source, folder / name)


class LocalChannel:
    """A ``Channel`` to a program on this computer."""

    def __init__(self, process: subprocess.Popen[bytes], errors: Path) -> None:
        self.process, self._errors = process, errors

    @property
    def errors(self) -> bytes:
        return self._errors.read_bytes()

    def send(self, data: bytes, _seconds: float) -> None:
        assert self.process.stdin is not None
        while data:
            data = data[self.process.stdin.write(data) :]

    def receive(self, seconds: float) -> bytes:
        assert self.process.stdout is not None
        if seconds <= 0 or not select.select([self.process.stdout], [], [], seconds)[0]:
            raise TimeoutError
        return os.read(self.process.stdout.fileno(), 1 << 20)

    def close(self) -> None:
        self.process.kill()


class LocalSandbox:
    """What the backend runs in the sandbox runs here, with the modules of the image."""

    def __init__(self, folder: Path, program: Path, port: int, upstream: str = "") -> None:
        self.upstream = upstream
        self.modules, self.program, self.port = folder / "modules", program, port
        self.history = folder / "history.db"
        self.ca = folder / "ca"
        self.programs: list[subprocess.Popen[bytes]] = []

    def python(self, code: str, *arguments: str) -> tuple[list[str], dict[str, str]]:
        """A command that runs ``code`` as the sandbox would, and its environment."""
        # -I -S: neither the repository nor an installed package can be imported.
        start = (
            f"import sys; sys.path.insert(0, {str(self.modules)!r}); import proxy_api; "
            f"proxy_api.PROXY = ('127.0.0.1', {self.port}); "
        )
        environment = {
            **os.environ,
            "AMBEROWL_HISTORY": str(self.history),
            "AMBEROWL_PROXY": str(self.program),
            "STRIX_PROXY_UPSTREAM": self.upstream,
        }
        return [sys.executable, "-I", "-S", "-c", start + code, *arguments], environment

    def run(self, code: str) -> str:
        command, environment = self.python(f"from proxy_api import *\n{code}")
        done = subprocess.run(  # noqa: S603
            command, env=environment, capture_output=True, text=True, check=False, timeout=60
        )
        assert done.returncode == 0, done.stderr
        return done.stdout

    def start(self, *arguments: str) -> subprocess.Popen[bytes]:
        """``proxy_api.py`` with these arguments, as the image would run it."""
        started, environment = self.python("sys.exit(proxy_api.main(sys.argv[1:]))", *arguments)
        process = subprocess.Popen(  # noqa: S603
            started,
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=(self.modules.parent / f"errors-{len(self.programs)}").open("w+b"),
            bufsize=0,
        )
        self.programs.append(process)
        return process

    async def open_channel(self, *command: str) -> LocalChannel:
        assert command == ("/usr/bin/python3", "/opt/strix-python/proxy_api.py", "serve")
        number = len(self.programs)
        return LocalChannel(self.start("serve"), self.modules.parent / f"errors-{number}")

    def stop(self) -> None:
        for process in self.programs:
            process.kill()
            process.wait()


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        return int(listener.getsockname()[1])


@contextmanager
def running_proxy(folder: Path, program: Path, upstream: str = "") -> Iterator[LocalSandbox]:
    folder.mkdir(exist_ok=True)
    sandbox = LocalSandbox(folder, program, _free_port(), upstream)
    copy_sandbox_modules(sandbox.modules)
    sandbox.ca.mkdir()
    with (folder / "proxy.log").open("wb") as log:
        process = subprocess.Popen(  # noqa: S603
            [
                *(str(program), "-listen", f"127.0.0.1:{sandbox.port}"),
                *("-history", str(sandbox.history), "-ca", str(sandbox.ca)),
                *(("-upstream", upstream) if upstream else ()),
            ],
            stdout=log,
            stderr=log,
        )
    try:
        deadline = time.monotonic() + 20
        while True:
            try:
                socket.create_connection(("127.0.0.1", sandbox.port), timeout=1).close()
                break
            except OSError:
                assert process.poll() is None, (folder / "proxy.log").read_text()
                assert time.monotonic() < deadline
                time.sleep(0.05)
        yield sandbox
    finally:
        sandbox.stop()
        process.terminate()
        process.wait(timeout=20)
