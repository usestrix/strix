"""The process of the native window: what it gets, and what its end means for the scan."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from rich.console import Console

from strix.interface import app_window, doctor, fork_update
from strix.interface.app_window import AppWindow
from strix.interface.web.cli import parse_gui_options


if TYPE_CHECKING:
    from collections.abc import Callable

TOKEN = "window-" + "t0k3n"
READY = "print('ready', flush=True)\n"
WAIT = "sys.stdin.read()\n"


def _until(condition: Callable[[], object]) -> None:
    end = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < end, "nothing happened"
        time.sleep(0.01)


class _Desk:
    """Opens windows that run a few lines of Python."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, folder: Path) -> None:
        self._monkeypatch = monkeypatch
        self.folder = folder
        self.windows: list[AppWindow] = []
        self.said = io.StringIO()

    def open(self, script: str) -> AppWindow:
        start = "import os, pathlib, sys\nfirst = sys.stdin.readline()\n"
        self._monkeypatch.setattr(
            app_window, "window_command", lambda: [sys.executable, "-c", start + script]
        )
        window = AppWindow(8123, TOKEN)
        window._console = Console(file=self.said, width=300)
        self.windows.append(window)
        window.open()
        return window


@pytest.fixture
def desk(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    monkeypatch.delenv(app_window.SOFTWARE_DRAWING, raising=False)
    monkeypatch.setattr(app_window, "_is_wsl", lambda: False)
    desk = _Desk(monkeypatch, tmp_path)
    yield desk
    for window in desk.windows:
        window.close()


def test_the_token_only_goes_through_the_pipe(
    desk: _Desk, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("LLM_API_KEY", "model-key")
    monkeypatch.setenv("QML_IMPORT_PATH", str(tmp_path))
    monkeypatch.setenv("QT_PLUGIN_PATH", str(tmp_path))
    seen = tmp_path / "seen"
    script = f"pathlib.Path({str(seen)!r}).write_text(first + repr((sys.argv, dict(os.environ))))\n"
    window = desk.open(script + READY + WAIT)
    _until(lambda: seen.exists() and seen.read_text().endswith(")"))
    first, _, rest = seen.read_text().partition("\n")
    assert TOKEN in first
    assert "8123" in first
    for hidden in (TOKEN, "model-key", "QML_IMPORT_PATH", "QT_PLUGIN_PATH"):
        assert hidden not in rest
    assert not window.quit


def test_the_window_never_imports_from_the_scanned_folder(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    started: list[Any] = []

    def popen(command: list[str], **options: Any) -> None:
        started.append((command, options))
        raise OSError("enough")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(app_window.subprocess, "Popen", popen)
    AppWindow(8123, TOKEN).open()
    ((command, options),) = started
    assert command == [sys.executable, "-P", "-m", "strix.app"]
    assert options["cwd"] == Path.home()


def test_closing_the_window_quits(desk: _Desk) -> None:
    window = desk.open(READY)
    closed = threading.Event()
    window.when_closed(closed.set)
    assert closed.wait(10)
    assert (window.quit, window.failed) == (True, False)
    assert not desk.said.getvalue()


def test_a_window_closed_between_two_scans_is_not_forgotten(desk: _Desk) -> None:
    window = desk.open(READY)
    _until(lambda: window.quit)
    closed = threading.Event()
    window.when_closed(closed.set)
    assert closed.is_set()


def test_a_crash_leaves_the_scan_alone_and_says_where_it_goes_on(desk: _Desk) -> None:
    starts = desk.folder / "starts"
    count = f"open({str(starts)!r}, 'a').write('x')\n"
    window = desk.open(count + READY + "sys.exit(1)")
    quitting: list[int] = []
    window.when_closed(lambda: quitting.append(1))
    _until(lambda: "Ctrl-C" in desk.said.getvalue())
    assert (window.quit, window.failed, quitting) == (False, True, [])
    assert "ended unexpectedly" in desk.said.getvalue()
    assert starts.read_text() == "x"
    assert f"http://127.0.0.1:8123/#token={TOKEN}" in desk.said.getvalue()


def test_a_window_that_cannot_draw_is_tried_without_the_graphics_card(
    desk: _Desk, tmp_path: Path
) -> None:
    script = (
        "if os.environ.get('QT_QUICK_BACKEND') != 'software': sys.exit(7)\n"
        f"pathlib.Path({str(tmp_path / 'drawn')!r}).touch()\n"
    )
    window = desk.open(script + READY + WAIT)
    _until((tmp_path / "drawn").exists)
    assert not window.failed
    assert not desk.said.getvalue()


def test_a_window_that_never_opens_says_why_without_control_characters(desk: _Desk) -> None:
    window = desk.open("sys.stderr.write('libEGL.so.1 is \\x1b]0;x\\x07missing\\n'); sys.exit(1)")
    _until(lambda: "Ctrl-C" in desk.said.getvalue())
    said = desk.said.getvalue()
    assert window.failed
    assert "could not open" in said
    assert "libEGL.so.1" in said
    assert "\x1b" not in said


def test_a_program_that_cannot_start_does_not_stop_the_scan(
    desk: _Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = AppWindow(8123, TOKEN)
    window._console = Console(file=desk.said, width=300)
    monkeypatch.setattr(app_window, "window_command", lambda: [str(desk.folder / "missing")])
    window.open()
    assert window.failed
    assert "could not open" in desk.said.getvalue()
    window.close()


def test_the_end_of_amberowl_closes_the_window(desk: _Desk) -> None:
    window = desk.open(READY + WAIT + "sys.exit(3)")
    process = window._process
    assert process is not None
    window.close()
    assert process.returncode == 3
    assert not (window.quit or window.failed or desk.said.getvalue())


def test_a_window_that_hangs_is_ended(desk: _Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app_window, "_CLOSE_SECONDS", 0.1)
    window = desk.open(READY + "import time; time.sleep(60)")
    window.close()
    assert window._process is not None
    assert window._process.poll() is not None


@pytest.mark.skipif(sys.platform == "win32", reason="process groups of POSIX")
def test_ctrl_c_does_not_reach_the_window(desk: _Desk) -> None:
    window = desk.open(READY + WAIT)
    assert window._process is not None
    assert os.getpgid(window._process.pid) != os.getpgid(0)


def test_wsl_draws_without_the_graphics_card(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(app_window.SOFTWARE_DRAWING, raising=False)
    monkeypatch.setattr(app_window, "_is_wsl", lambda: True)
    assert app_window.window_environment()[app_window.SOFTWARE_DRAWING] == "software"
    monkeypatch.setenv(app_window.SOFTWARE_DRAWING, "rhi")
    assert app_window.window_environment()[app_window.SOFTWARE_DRAWING] == "rhi"


def test_only_wsl_gets_a_title_bar_of_our_own(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(app_window.FRAME, raising=False)
    monkeypatch.setattr(app_window, "_is_wsl", lambda: False)
    assert app_window.FRAME not in app_window.window_environment()
    monkeypatch.setattr(app_window, "_is_wsl", lambda: True)
    assert app_window.window_environment()[app_window.FRAME] == "own"
    monkeypatch.setenv(app_window.FRAME, "system")
    assert app_window.window_environment()[app_window.FRAME] == "system"


# --- before it opens ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("binary", "installed", "system", "display", "problem", "fix"),
    [
        (True, True, "Darwin", "", "no window", "pipx install"),
        (False, False, "Darwin", "", "not installed", "[app]"),
        (False, True, "Linux", "", "no display", "graphical display"),
        (False, True, "Linux", ":0", "", ""),
        (False, True, "Darwin", "", "", ""),
        (False, True, "Windows", "", "", ""),
    ],
)
def test_what_keeps_the_window_from_opening(
    monkeypatch: pytest.MonkeyPatch,
    binary: bool,
    installed: bool,
    system: str,
    display: str,
    problem: str,
    fix: str,
) -> None:
    monkeypatch.setattr(app_window, "is_binary_install", lambda: binary)
    monkeypatch.setattr(fork_update, "is_binary_install", lambda: binary)
    monkeypatch.setattr(app_window, "app_installed", lambda: installed)
    monkeypatch.setattr(app_window.platform, "system", lambda: system)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setenv("DISPLAY", display)
    found = app_window.app_problem()
    assert problem in found[0]
    assert fix in found[1]
    assert bool(found[0]) == bool(problem)


def test_doctor_only_notes_a_missing_window(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor, "app_problem", lambda: ("", ""))
    monkeypatch.setattr(doctor, "loading_problem", lambda: "")
    assert doctor._app_check().ok
    monkeypatch.setattr(doctor, "loading_problem", lambda: "no libEGL.so.1")
    broken = doctor._app_check()
    assert "libEGL.so.1" in broken.detail
    assert (broken.ok, broken.required) == (False, False)
    monkeypatch.setattr(doctor, "app_problem", lambda: ("not installed", "Install it"))
    assert "Install it" in doctor._app_check().fix


def test_the_check_survives_a_window_that_hangs(monkeypatch: pytest.MonkeyPatch) -> None:
    def hang(*_: Any, **__: Any) -> None:
        raise subprocess.TimeoutExpired("window", 1)

    monkeypatch.setattr(app_window.subprocess, "run", hang)
    assert "answer" in app_window.loading_problem()


def test_the_check_says_what_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    code = "import sys; print('Traceback', file=sys.stderr); sys.exit('no \\x1b[31mlibEGL.so.1')"
    monkeypatch.setattr(app_window, "window_command", lambda *_: [sys.executable, "-c", code])
    problem = app_window.loading_problem()
    assert "libEGL.so.1" in problem
    assert "\x1b" not in problem


def test_a_window_that_does_not_appear_is_reported(
    desk: _Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app_window, "_OPEN_SECONDS", 0.1)
    window = desk.open(WAIT)
    _until(lambda: TOKEN in desk.said.getvalue())
    assert "has not appeared yet" in desk.said.getvalue()
    assert not window.failed


@pytest.mark.skipif(sys.platform == "win32", reason="shell of POSIX")
def test_a_browser_left_open_does_not_hide_that_the_window_went(desk: _Desk) -> None:
    # It inherits the output of the window and lives on.
    browser = "import subprocess\nsubprocess.Popen(['sleep', '15'], stderr=subprocess.DEVNULL)\n"
    window = desk.open(READY + browser)
    closed = threading.Event()
    window.when_closed(closed.set)
    assert closed.wait(5)


def test_app_takes_the_flags_of_the_gui_but_no_open() -> None:
    options = parse_gui_options(["--port", "9000", "-t", "example.com"], window=True)
    assert options.window
    assert options.open_browser
    assert (options.port, options.scan_argv) == (9000, ["-t", "example.com"])
    assert parse_gui_options(["--no-open"], window=True).scan_argv == ["--no-open"]
    assert not parse_gui_options([]).window
