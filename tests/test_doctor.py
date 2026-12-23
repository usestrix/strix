"""What a scan needs from this computer is checked and explained before it starts."""

from __future__ import annotations

import signal
import subprocess
import sys
import webbrowser
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface import doctor
from strix.runtime import docker_connection


if TYPE_CHECKING:
    from pathlib import Path


def _browser(
    monkeypatch: pytest.MonkeyPatch, name: str, *, programs: tuple[str, ...] = (), default: str = ""
) -> None:
    monkeypatch.setattr(webbrowser, "get", lambda: SimpleNamespace(name=name))
    monkeypatch.setattr(
        doctor.shutil, "which", lambda program: f"/bin/{program}" if program in programs else None
    )
    monkeypatch.setattr(
        doctor.subprocess, "run", lambda *_a, **_k: subprocess.CompletedProcess([], 0, default, "")
    )


@pytest.mark.parametrize(
    ("name", "programs", "default", "found"),
    [
        ("firefox", (), "", True),
        ("/usr/bin/lynx", (), "", False),
        ("www-browser", (), "", False),
        ("/opt/remote/browser.sh", (), "", True),
        # xdg-utils without any browser: the case that opened nothing and said nothing.
        ("xdg-open", ("xdg-settings",), "\n", False),
        ("xdg-open", ("xdg-settings",), "firefox.desktop\n", True),
        ("xdg-open", ("xdg-settings", "chromium"), "", True),
        ("xdg-open", (), "", True),
        ("gio", ("xdg-settings",), "", False),
    ],
)
def test_a_browser_is_only_found_if_it_can_show_the_page(
    monkeypatch: pytest.MonkeyPatch, name: str, programs: tuple[str, ...], default: str, found: bool
) -> None:
    _browser(monkeypatch, name, programs=programs, default=default)
    assert doctor.has_browser() is found


def test_the_browser_of_windows_counts_on_wsl(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "wslview").touch()
    link = tmp_path / "www-browser"
    link.symlink_to(tmp_path / "wslview")
    _browser(monkeypatch, "www-browser")
    monkeypatch.setattr(doctor.shutil, "which", lambda _program: str(link))
    assert doctor.has_browser() is True


def _linux(monkeypatch: pytest.MonkeyPatch, *, system: str = "kali", root: bool = False) -> None:
    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(doctor.platform, "freedesktop_os_release", lambda: {"ID": system})
    monkeypatch.setattr(doctor.os, "geteuid", lambda: 0 if root else 1000, raising=False)
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(
        doctor.shutil, "which", lambda program: "/bin/apt-get" if program == "apt-get" else None
    )


class _Install:
    """The answer to the question, and a browser that is there once it was installed."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *, answer: bool, works: bool = True):
        self.asked = 0
        self.ran: list[list[str]] = []
        self._answer = answer
        self._works = works
        monkeypatch.setattr(doctor, "has_browser", lambda: bool(self.ran) and self._works)
        monkeypatch.setattr(doctor.Confirm, "ask", self._ask)
        monkeypatch.setattr(doctor.subprocess, "run", self._run)

    def _ask(self, *_args: Any, **_kwargs: Any) -> bool:
        self.asked += 1
        return self._answer

    def _run(self, command: list[str], **_kwargs: Any) -> None:
        self.ran.append(command)
        if not self._works:
            raise subprocess.CalledProcessError(100, command)


@pytest.mark.parametrize(
    ("system", "root", "command"),
    [
        ("kali", False, ["sudo", "apt-get", "install", "firefox-esr", "xdg-utils"]),
        ("ubuntu", True, ["apt-get", "install", "firefox", "xdg-utils"]),
    ],
)
def test_the_gui_installs_a_browser_after_a_yes(
    monkeypatch: pytest.MonkeyPatch, system: str, root: bool, command: list[str]
) -> None:
    _linux(monkeypatch, system=system, root=root)
    install = _Install(monkeypatch, answer=True)
    assert doctor.prepare_browser(8123, may_ask=True) is True
    assert install.ran == [command]


@pytest.mark.parametrize(
    ("answer", "may_ask", "asked"), [(False, True, 1), (True, False, 0)], ids=["no", "no-terminal"]
)
def test_nothing_is_installed_without_a_yes(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answer: bool,
    may_ask: bool,
    asked: int,
) -> None:
    _linux(monkeypatch)
    install = _Install(monkeypatch, answer=answer)
    assert doctor.prepare_browser(8123, may_ask=may_ask) is False
    assert (install.asked, install.ran) == (asked, [])
    assert "sudo apt-get install firefox-esr" in capsys.readouterr().out


@pytest.mark.parametrize("ending", [KeyboardInterrupt, EOFError])
def test_leaving_the_question_ends_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, ending: type[BaseException]
) -> None:
    _linux(monkeypatch)
    install = _Install(monkeypatch, answer=True)

    def leave(*_args: Any, **_kwargs: Any) -> bool:
        raise ending

    monkeypatch.setattr(doctor.Confirm, "ask", leave)
    with pytest.raises(SystemExit) as ended:
        doctor.prepare_browser(8123, may_ask=True)
    assert ended.value.code == 130
    assert install.ran == []


@pytest.mark.skipif(sys.platform == "win32", reason="Linux package managers only")
def test_ctrl_c_leaves_ending_to_the_package_manager(tmp_path: Path) -> None:
    done = tmp_path / "done"
    before = signal.getsignal(signal.SIGINT)
    script = (
        "import os, pathlib, signal, time\n"
        "signal.signal(signal.SIGINT, lambda *_: None)\n"
        "os.kill(os.getppid(), signal.SIGINT)\n"
        "time.sleep(0.6)\n"
        f"pathlib.Path({str(done)!r}).touch()\n"
    )
    doctor._install([sys.executable, "-c", script])
    assert done.exists()
    assert signal.getsignal(signal.SIGINT) is before


def test_a_failed_installation_is_reported(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _linux(monkeypatch)
    _Install(monkeypatch, answer=True, works=False)
    assert doctor.prepare_browser(8123, may_ask=True) is False
    assert "The installation failed" in capsys.readouterr().out


def test_without_a_display_the_gui_opens_on_another_computer(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _linux(monkeypatch)
    install = _Install(monkeypatch, answer=True)
    monkeypatch.delenv("DISPLAY")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert doctor.prepare_browser(8123, may_ask=True) is False
    assert (install.asked, install.ran) == (0, [])
    assert "ssh -L 8123:127.0.0.1:8123" in capsys.readouterr().out


@pytest.fixture
def _ready(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(doctor, "has_browser", lambda: True)
    monkeypatch.setattr(doctor.shutil, "which", lambda program: f"/bin/{program}")
    client: Any = SimpleNamespace(
        close=lambda: None,
        info=lambda: {"OperatingSystem": "Docker Desktop", "DockerRootDir": "."},
        api=SimpleNamespace(images=list),
    )
    monkeypatch.setattr(doctor, "connect_docker", lambda: client)
    monkeypatch.setattr(doctor, "image_exists", lambda _client, _image: True)


@pytest.mark.usefixtures("_ready")
def test_a_ready_computer_passes(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert doctor.run_doctor([]) == 0
    assert list(tmp_path.iterdir()) == []
    said = capsys.readouterr().out
    assert "Ready to scan" in said
    assert "running (Docker Desktop)" in said
    assert "missing" not in said


@pytest.mark.usefixtures("_ready")
@pytest.mark.parametrize(
    ("image", "former", "expected"),
    [
        (doctor.DEFAULT_IMAGE, "registry.example/former:1", "under its former name"),
        (doctor.DEFAULT_IMAGE, None, "not built yet"),
        ("registry.example/own:1", None, "not downloaded yet"),
    ],
)
def test_a_missing_image_says_where_it_will_come_from(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    image: str,
    former: str | None,
    expected: str,
) -> None:
    settings = SimpleNamespace(runtime=SimpleNamespace(image=image))
    monkeypatch.setattr(doctor, "load_settings", lambda: settings)
    monkeypatch.setattr(doctor, "image_exists", lambda _client, _image: False)
    monkeypatch.setattr(doctor, "find_former_image", lambda _client, _image: former)
    assert doctor.run_doctor([]) == 0
    assert expected in capsys.readouterr().out


@pytest.mark.usefixtures("_ready")
def test_optional_things_do_not_fail_the_check(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(doctor, "has_browser", lambda: False)
    monkeypatch.setattr(doctor, "former_install", lambda: "pipx uninstall strix-agent")
    monkeypatch.setattr(doctor, "image_exists", lambda _client, _image: False)
    monkeypatch.setattr(doctor, "find_former_image", lambda _client, _image: None)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setattr(doctor.shutil, "disk_usage", lambda _path: SimpleNamespace(free=3e9))
    assert doctor.run_doctor([]) == 0
    said = capsys.readouterr().out
    assert "not built yet" in said
    assert "The web GUI needs one" in said
    assert "pipx uninstall strix-agent" in said
    assert "3 GB free" in said
    assert "needs about 10 GB" in said


def test_space_of_another_computer_is_not_guessed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")
    assert doctor._space_check("/not/on/this/computer") == []
    monkeypatch.setattr(doctor.platform, "system", lambda: "Darwin")
    assert len(doctor._space_check("/not/on/this/computer")) == 1
    monkeypatch.setenv("DOCKER_HOST", "ssh://build.example")
    assert doctor._space_check("/not/on/this/computer") == []


@pytest.mark.usefixtures("_ready")
@pytest.mark.parametrize("cause", ["program", "daemon", "folder"])
def test_what_a_scan_cannot_do_without_fails_with_the_way_out(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], cause: str
) -> None:
    if cause == "program":
        monkeypatch.setattr(doctor.shutil, "which", lambda _program: None)
    elif cause == "daemon":

        def refuse() -> None:
            endpoint: Any = SimpleNamespace(label="unix:///var/run/docker.sock")
            raise docker_connection.DockerConnectionError(endpoint, OSError("refused"))

        monkeypatch.setattr(doctor, "connect_docker", refuse)
    else:

        def denied(_path: Path, **_kwargs: Any) -> None:
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(doctor.Path, "touch", denied)
    assert doctor.run_doctor([]) == 1
    said = capsys.readouterr().out
    assert "A scan cannot run yet" in said
    fix = {"program": "Install Docker", "daemon": "Start Docker", "folder": "may write to"}[cause]
    assert fix in said


def test_unknown_words_are_refused(capsys: pytest.CaptureFixture[str]) -> None:
    assert doctor.run_doctor(["--help"]) == 0
    assert doctor.run_doctor(["now"]) == 2
    assert "Usage" in capsys.readouterr().out
