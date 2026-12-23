"""Open the native window of ``amberowl app`` and notice when it goes.

The window is a process of its own that talks to the server of the web GUI. Closing it is
the operator's way to quit and gives exit code 0. Anything else means that the window
failed: the scan goes on, and the terminal says where to follow it.
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import logging
import os
import platform
import shlex
import shutil
import subprocess
import sys
import threading
from collections import deque
from pathlib import Path
from typing import IO, TYPE_CHECKING, cast

from rich.console import Console

from strix.interface.branding import command
from strix.interface.fork_update import app_install_command
from strix.interface.terminal_text import sanitize_terminal_text
from strix.interface.update_check import is_binary_install
from strix.interface.web.connection import without_credentials


if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

SOFTWARE_DRAWING = "QT_QUICK_BACKEND"
# The same name as in strix.app.window, which loads Qt.
FRAME = "AMBEROWL_WINDOW_FRAME"
# These would make Qt load code from somewhere else.
_FOREIGN_CODE = ("QML", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH", "QT_QUICK_CONTROLS")
_CLOSE_SECONDS = 3
# Enough for the first start on a slow disk.
_OPEN_SECONDS = 30
_CHECK_SECONDS = 60
_QT_LIBRARIES = {
    "apt-get": (
        "install libegl1 libgl1 libdbus-1-3 libfontconfig1 libglib2.0-0 libxkbcommon0 "
        "libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 "
        "libxcb-randr0 libxcb-render-util0 libxcb-shape0 libxcb-xkb1 libsm6 libx11-xcb1 "
        "libwayland-client0 libwayland-cursor0"
    ),
    "dnf": (
        "install mesa-libEGL mesa-libGL dbus-libs fontconfig glib2 libxkbcommon "
        "libxkbcommon-x11 xcb-util-cursor xcb-util-image xcb-util-keysyms "
        "xcb-util-renderutil xcb-util-wm libSM libX11-xcb libwayland-client libwayland-cursor"
    ),
}


def _is_wsl() -> bool:
    return platform.system() == "Linux" and "microsoft" in platform.release().lower()


def window_command(*arguments: str) -> list[str]:
    # -P: never import from the working directory, which may be the code under test.
    return [sys.executable, "-P", "-m", "strix.app", *arguments]


def window_environment() -> dict[str, str]:
    environment = {
        name: value
        for name, value in without_credentials(os.environ).items()
        if not name.upper().startswith(_FOREIGN_CODE)
    }
    if _is_wsl():
        # The graphics driver of WSL is not there on every computer.
        environment.setdefault(SOFTWARE_DRAWING, "software")
        environment.setdefault(FRAME, "own")
    return environment


def _missing_libraries() -> str:
    for manager, packages in _QT_LIBRARIES.items():
        if shutil.which(manager):
            root = [] if os.geteuid() == 0 else ["sudo"]
            return f"Install what the window needs: {shlex.join([*root, manager])} {packages}"
    return "Install the libraries listed at https://doc.qt.io/qt-6/linux-requirements.html"


def window_repair() -> str:
    return _missing_libraries() if platform.system() == "Linux" else "Try to install it again."


def app_installed() -> bool:
    return importlib.util.find_spec("PySide6") is not None


def app_problem() -> tuple[str, str]:
    """What keeps the window from opening on this computer, and what helps. Empty if nothing."""
    if is_binary_install():
        return "this build has no window", f"Install amberowl with: {app_install_command()}"
    if not app_installed():
        return "not installed", f"Install it with: {app_install_command()}"
    if platform.system() == "Linux" and not (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    ):
        fix = "This shell has no graphical display."
        if _is_wsl():
            fix += " In Windows, run: wsl --update"
        return "no display", fix
    return "", ""


def _clean(line: bytes) -> str:
    return sanitize_terminal_text(line.decode(errors="replace")).strip()[:300]


def loading_problem() -> str:
    """Load the window without showing it. Only that finds a missing system library."""
    try:
        done = subprocess.run(  # noqa: S603
            window_command("--check"),
            env=window_environment(),
            cwd=Path.home(),
            capture_output=True,
            timeout=_CHECK_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "it does not answer"
    except OSError as exc:
        return str(exc)
    if done.returncode == 0:
        return ""
    lines = [_clean(line) for line in done.stderr.splitlines() if line.strip()]
    return lines[-1] if lines else f"it ended with code {done.returncode}"


class AppWindow:
    """The window process, from the first scan to the last."""

    def __init__(self, port: int, token: str) -> None:
        self._port = port
        self.token = token
        self._process: subprocess.Popen[bytes] | None = None
        self._lock = threading.Lock()
        self._closing = False
        self._on_quit: Callable[[], object] | None = None
        self._errors: deque[str] = deque(maxlen=6)
        # Made here, because the output of the scan is redirected later.
        self._console = Console(file=sys.stdout, highlight=False, soft_wrap=True)
        # Whether the operator closed it, to quit.
        self.quit = False
        # Whether it is gone although the scan goes on.
        self.failed = False

    def open(self) -> None:
        self._start(window_environment())

    def when_closed(self, on_quit: Callable[[], object] | None) -> None:
        """Call from a thread once the operator closes the window, or now if that happened."""
        with self._lock:
            self._on_quit = on_quit
            already = self.quit
        if already and on_quit is not None:
            on_quit()

    def close(self) -> None:
        """Take the window away, because amberowl ends."""
        with self._lock:
            self._closing = True
            process = self._process
        if process is None:
            return
        self._let_go(process)
        try:
            process.wait(_CLOSE_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    @staticmethod
    def _let_go(process: subprocess.Popen[bytes]) -> None:
        with contextlib.suppress(OSError):
            cast("IO[bytes]", process.stdin).close()

    def _start(self, environment: dict[str, str]) -> None:
        with self._lock:
            if self._closing:
                return
            try:
                process = subprocess.Popen(  # noqa: S603
                    window_command(),
                    env=environment,
                    cwd=Path.home(),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    # Ctrl-C in the terminal is for the scan, which decides when it is over.
                    start_new_session=sys.platform != "win32",
                    creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
                )
            except OSError as exc:
                self._errors.append(str(exc))
                self.failed = True
                process = None
            self._process = process
        if process is None:
            self._report(ready=False)
            return
        # Other programs can read arguments and the environment, but not this pipe.
        start = json.dumps({"port": self._port, "token": self.token})
        stdin = cast("IO[bytes]", process.stdin)
        with contextlib.suppress(OSError, ValueError):
            stdin.write(start.encode() + b"\n")
            stdin.flush()
        threading.Thread(target=self._watch, args=(process, environment), daemon=True).start()

    def _read_errors(self, stream: IO[bytes]) -> None:
        for line in stream:
            self._errors.append(_clean(line))

    def _watch(self, process: subprocess.Popen[bytes], environment: dict[str, str]) -> None:
        errors = threading.Thread(target=self._read_errors, args=(process.stderr,), daemon=True)
        errors.start()
        late = threading.Timer(_OPEN_SECONDS, self._report_late)
        late.daemon = True
        late.start()
        with cast("IO[bytes]", process.stdout) as stdout:
            ready = stdout.readline().strip() == b"ready"
        late.cancel()
        code = process.wait()
        errors.join(1)
        self._let_go(process)
        with self._lock:
            if self._closing:
                return
            self.quit = code == 0
            # A driver that cannot draw ends the window before its first picture.
            again = not (self.quit or ready or SOFTWARE_DRAWING in environment)
            self.failed = not (self.quit or again)
            on_quit = self._on_quit
        if again:
            self._errors.clear()
            self._start({**environment, SOFTWARE_DRAWING: "software"})
        elif self.failed:
            self._report(ready=ready)
        elif on_quit is not None:
            on_quit()

    def _report_late(self) -> None:
        if not self._closing:
            self._point_to_browser("has not appeared yet")

    def _point_to_browser(self, said: str) -> None:
        self._console.print(
            f"\nThe amberowl window {said}. The scan goes on. Follow it and answer its "
            "approvals in the browser at:",
            style="bold yellow",
        )
        self._console.print(f"  http://127.0.0.1:{self._port}/#token={self.token}", markup=False)

    def _report(self, *, ready: bool) -> None:
        self._point_to_browser("ended unexpectedly" if ready else "could not open")
        if not ready:
            for line in self._errors:
                self._console.print(f"  {line}", style="dim", markup=False)
            self._console.print(window_repair(), markup=False)
        self._console.print("Press Ctrl-C to stop the scan and quit.\n", style="dim")


def explain_problem(problem: str, fix: str) -> str:
    return (
        f"The app window cannot open: {problem}. {fix}\n"
        f"The same is there in the browser: {command()} gui"
    )
