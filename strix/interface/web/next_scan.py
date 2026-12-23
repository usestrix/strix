"""Set up another scan after one was closed, each in a process of its own.

A scan leaves secrets, provider settings and open connections behind in its process, so
the next one gets a fresh process. The first process stays: it keeps the port, waits, and
starts the next one with the same port and token, so the open page only reconnects.

What the new process needs goes through its standard input, because other programs can
read arguments and the initial environment. That pipe stays open: when it closes, the
first process is gone and the scan has to stop.
"""

from __future__ import annotations

import base64
import contextlib
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, NoReturn, cast

from strix.config.loader import config_override
from strix.interface.web.connection import without_credentials


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.interface.app_window import AppWindow

logger = logging.getLogger(__name__)

WORKER_FLAG = "--worker"
# Limits and preferences of the last scan, which the next one starts with. What belongs to
# a target (scope patterns, accounts, secrets, brief) does not follow to another one.
KEPT_OPTIONS = (
    "hard_scope",
    "rate_limit",
    "max_budget_usd",
    "max_turns",
    "scan_mode",
    "report_language",
    "cvss_version",
)


@dataclass(frozen=True)
class NextScan:
    """What the page keeps when its scan is closed."""

    listener: socket.socket
    token: str
    opens_browser: bool
    # From before the scan: the engine copies keys and addresses into the environment, and
    # the next scan would take them for the user's own and send them to another provider.
    environment: dict[str, str] = field(repr=False)
    options: dict[str, Any]
    folder: str
    # Whether the closed scan ended with an error.
    failed: bool = False
    # Whether the native window is there for it. Only set for the process of the scan.
    in_window: bool = False


def _command() -> list[str]:
    if getattr(sys, "frozen", False):
        command = [sys.executable]
    else:
        # -P: never import from the working directory, which may be the code under test.
        command = [sys.executable, "-P", "-m", "strix.interface.main"]
    config = config_override()
    return [*command, "gui", WORKER_FLAG, *(["--config", str(config)] if config else [])]


def _leave_it_to_the_scan(_signal: int, _frame: object) -> None:
    """Not SIG_IGN, which the new process would inherit."""


def serve_next_scans(following: NextScan, window: AppWindow | None = None) -> int:
    """Run one process after another until someone quits. Returns the exit code."""
    environment, options, folder = following.environment, following.options, following.folder
    # Ctrl-C reaches both processes. The one with the scan decides when it is over.
    previous = signal.signal(signal.SIGINT, _leave_it_to_the_scan)
    try:
        while True:
            if window is not None and window.quit:
                return 0
            code, result = _run_worker(following, environment, options, folder, window)
            if result is None:
                return code
            environment, options, folder = (
                result[name] for name in ("environment", "options", "folder")
            )
    finally:
        signal.signal(signal.SIGINT, previous)
        following.listener.close()


def _run_worker(
    following: NextScan,
    environment: dict[str, str],
    options: dict[str, Any],
    folder: str,
    window: AppWindow | None = None,
) -> tuple[int, dict[str, Any] | None]:
    listener = following.listener
    process = subprocess.Popen(  # noqa: S603
        _command(),
        env=without_credentials(environment),
        # Not the folder of the scans, which can hold files that Python would import.
        cwd=Path.home(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        pass_fds=() if sys.platform == "win32" else (listener.fileno(),),
    )
    stdin, stdout = cast("IO[bytes]", process.stdin), cast("IO[bytes]", process.stdout)
    result = b""
    with stdin, stdout:
        # The packaged binary starts itself a second time, so only it knows its number.
        if number := stdout.readline().strip():
            request = {
                "program": sys.argv[0],
                "token": following.token,
                "opens_browser": following.opens_browser,
                "environment": environment,
                "options": options,
                "folder": folder,
                "in_window": window is not None and not window.failed,
                "listener": _share(listener, int(number)),
            }
            try:
                stdin.write(json.dumps(request).encode() + b"\n")
                stdin.flush()
            except OSError:
                logger.warning("the next scan ended before it began", exc_info=True)
            if window is not None:
                # Without this end of the pipe, the process stops its scan and quits.
                window.when_closed(lambda: _close_pipe(stdin))
            result = stdout.read()
            if window is not None:
                window.when_closed(None)
    code = process.wait()
    return code, cast("dict[str, Any]", json.loads(result)) if result else None


def _close_pipe(pipe: IO[bytes]) -> None:
    with contextlib.suppress(OSError):
        pipe.close()


def _share(listener: socket.socket, process_id: int) -> int | str:
    if sys.platform == "win32":
        return base64.b64encode(listener.share(process_id)).decode()
    return listener.fileno()


def _take(shared: int | str) -> socket.socket:
    if sys.platform == "win32":
        return socket.fromshare(base64.b64decode(str(shared)))
    listener = socket.socket(fileno=int(shared))
    # Programs that this scan starts must not hold the port.
    listener.set_inheritable(False)
    return listener


class Worker:
    """The side of the process that runs one of the next scans."""

    def __init__(self) -> None:
        # Libraries and other programs use the standard streams. Move the pipes away from
        # them, so that only this class talks to the first process.
        self._requests = os.fdopen(os.dup(0), "rb")
        self._results = os.fdopen(os.dup(1), "wb")
        with Path(os.devnull).open("rb") as nothing:
            os.dup2(nothing.fileno(), 0)
        os.dup2(2, 1)
        cast("Any", sys.stdout).reconfigure(line_buffering=True)
        self._results.write(f"{os.getpid()}\n".encode())
        self._results.flush()
        line = self._requests.readline()
        if not line:
            sys.exit(1)
        request: dict[str, Any] = json.loads(line)
        sys.argv[0] = request["program"]
        os.environ.clear()
        os.environ.update(request["environment"])
        # Someone can have removed it meanwhile. The start page shows which one it is.
        with contextlib.suppress(OSError):
            os.chdir(request["folder"])
        self.start = NextScan(
            listener=_take(request["listener"]),
            token=request["token"],
            opens_browser=request["opens_browser"],
            environment=request["environment"],
            options=request["options"],
            folder=request["folder"],
            in_window=request.get("in_window", False),
        )

    def when_left_alone(self, callback: Callable[[], object]) -> None:
        """Call back from a thread once the first process is gone."""

        def wait() -> None:
            self._requests.read()
            callback()

        threading.Thread(target=wait, daemon=True).start()

    def finish(self, following: NextScan) -> NoReturn:
        """Ask for the next process. It starts with the model chosen here."""
        following.listener.close()
        answer = {name: getattr(following, name) for name in ("environment", "options", "folder")}
        with self._results:
            self._results.write(json.dumps(answer).encode())
        sys.exit(0)


__all__ = ["KEPT_OPTIONS", "WORKER_FLAG", "NextScan", "Worker", "serve_next_scans"]
