import ast
import importlib
import json
import re
import subprocess
import sys
import time
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from typing import Any, Self

import pytest
import requests
from rich.console import Console

from strix import amberowl_version
from strix.amberowl_version import VERSION as REAL_VERSION
from strix.interface import cli_args, fork_update, update_check


# The real cache locations, captured before the fixture redirects them.
REAL_FORK_CACHE = fork_update._CACHE_PATH
REAL_UPSTREAM_CACHE = update_check._CACHE_PATH
REPO_ROOT = Path(__file__).resolve().parents[1]


def _no_network(*_: Any, **__: Any) -> Any:
    raise AssertionError("unexpected network request")


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fork_update.requests, "get", _no_network)
    monkeypatch.setattr(fork_update, "_CACHE_PATH", tmp_path / "fork-update-check.json")
    monkeypatch.setattr(update_check, "_CACHE_PATH", tmp_path / "update-check.json")
    monkeypatch.setattr(fork_update, "_background_thread", None)
    monkeypatch.setattr(fork_update, "VERSION", "1.16.3")
    monkeypatch.delenv("STRIX_NO_UPDATE_CHECK", raising=False)
    for key in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "BUILDKITE", "CIRCLECI"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(fork_update, "is_binary_install", lambda: False)
    # A pipx venv without a suffix, unless a test says otherwise.
    venv = tmp_path / "venvs" / "amberowl"
    venv.mkdir(parents=True)
    monkeypatch.setattr(fork_update.sys, "prefix", str(venv))


def _console() -> Console:
    return Console(record=True, width=200)


class _Response:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status_code = status

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"status {self.status_code}")

    def iter_content(self, chunk_size: int = 1024) -> Any:
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i : i + chunk_size]


def _serve(monkeypatch: pytest.MonkeyPatch, body: bytes, status: int = 200) -> list[str]:
    urls: list[str] = []

    def fake_get(url: str, **_: Any) -> _Response:
        urls.append(url)
        return _Response(body, status)

    monkeypatch.setattr(fork_update.requests, "get", fake_get)
    return urls


# --- fetching the published fork version --------------------------------------


def test_fetch_reads_fork_version_from_the_fork_main_branch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = b'"""Doc."""\n\nVERSION = "1.17.0"\n\n\ndef display_version(x): ...\n'
    urls = _serve(monkeypatch, body)
    assert fork_update._fetch_latest_fork_version() == "1.17.0"
    assert urls == [
        "https://raw.githubusercontent.com/jakobkretz/amberowl/main/strix/amberowl_version.py"
    ]


def test_installations_up_to_1_49_0_still_hear_of_updates() -> None:
    """They look for exactly this line in this file, and import it after an update."""
    text = (REPO_ROOT / "strix" / "fork_version.py").read_text(encoding="utf-8")
    assert re.findall(r'^FORK_VERSION = "(\d+\.\d+\.\d+)"\r?$', text, re.MULTILINE) == [
        REAL_VERSION
    ]
    assert importlib.import_module("strix.fork_version").FORK_VERSION == REAL_VERSION


def test_the_real_fork_version_file_matches_what_the_check_reads() -> None:
    text = (REPO_ROOT / "strix" / "amberowl_version.py").read_text(encoding="utf-8")
    match = fork_update._REMOTE_RE.search(text)
    assert match is not None
    assert match.group(1) == REAL_VERSION


def test_fetch_accepts_crlf_line_endings(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(monkeypatch, b'"""Doc."""\r\nVERSION = "1.17.0"\r\n')
    assert fork_update._fetch_latest_fork_version() == "1.17.0"


@pytest.mark.parametrize(
    "body",
    [
        b"nothing here",
        b'VERSION = "1.17"\n',
        b'VERSION = "1.17.0; rm -rf /"\n',
        b'VERSION = "1.17.0-rc.1"\n',
    ],
)
def test_fetch_rejects_missing_or_malformed_versions(
    monkeypatch: pytest.MonkeyPatch, body: bytes
) -> None:
    _serve(monkeypatch, body)
    assert fork_update._fetch_latest_fork_version() is None


def test_fetch_reads_at_most_the_size_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    padding = b"#" * (fork_update._MAX_BYTES + 10) + b"\n"
    _serve(monkeypatch, padding + b'VERSION = "9.0.0"\n')
    assert fork_update._fetch_latest_fork_version() is None


def test_fetch_returns_none_on_http_error_and_exceptions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _serve(monkeypatch, b'VERSION = "1.17.0"\n', status=404)
    assert fork_update._fetch_latest_fork_version() is None

    def boom(*_: Any, **__: Any) -> Any:
        raise requests.ConnectionError("offline")

    monkeypatch.setattr(fork_update.requests, "get", boom)
    assert fork_update._fetch_latest_fork_version() is None


# --- comparing against the local fork version ---------------------------------


@pytest.mark.parametrize(
    ("latest", "expected"),
    [("1.17.0", "1.17.0"), ("1.16.3", None), ("1.16.2", None), ("2.0.0", "2.0.0")],
)
def test_available_update_compares_with_fork_version(latest: str, expected: str | None) -> None:
    fork_update._write_cache(latest_version=latest, checked_at=time.time())
    assert fork_update.get_available_update() == expected


def test_skipped_version_is_quiet_until_a_newer_one() -> None:
    fork_update._write_cache(latest_version="1.17.0", checked_at=time.time())
    fork_update.skip_version("1.17.0")
    assert fork_update.get_available_update() is None
    assert fork_update.get_available_update(respect_skip=False) == "1.17.0"
    fork_update._write_cache(latest_version="1.18.0")
    assert fork_update.get_available_update() == "1.18.0"


@pytest.mark.parametrize(("key", "value"), [("STRIX_NO_UPDATE_CHECK", "1"), ("CI", "true")])
def test_disabled_by_env(monkeypatch: pytest.MonkeyPatch, key: str, value: str) -> None:
    fork_update._write_cache(latest_version="9.0.0", checked_at=time.time())
    monkeypatch.setenv(key, value)
    assert fork_update.get_available_update() is None
    called: list[bool] = []
    monkeypatch.setattr(fork_update, "_refresh_cache", lambda: called.append(True))
    fork_update.start_background_check()
    assert fork_update._background_thread is None
    assert called == []


def test_upstream_cache_never_triggers_a_fork_notice() -> None:
    update_check._write_cache(latest_version="9.9.9", checked_at=time.time())
    assert fork_update.get_available_update() is None


def test_fork_cache_is_a_separate_file() -> None:
    assert REAL_FORK_CACHE != REAL_UPSTREAM_CACHE
    assert REAL_FORK_CACHE.parent == REAL_UPSTREAM_CACHE.parent
    assert REAL_FORK_CACHE.name == "fork-update-check.json"


def test_corrupt_cache_is_ignored_and_rewritten() -> None:
    fork_update._CACHE_PATH.write_text("[1, 2", encoding="utf-8")
    assert fork_update.get_available_update() is None
    assert fork_update._write_cache(latest_version="1.17.0") is True
    assert fork_update.get_available_update() == "1.17.0"


def test_a_failed_check_waits_a_day(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fork_update, "_fetch_latest_fork_version", lambda: None)
    fork_update._refresh_cache()
    calls: list[bool] = []
    monkeypatch.setattr(fork_update, "_refresh_cache", lambda: calls.append(True))
    fork_update.start_background_check()
    assert fork_update._background_thread is None
    assert calls == []


def test_background_check_respects_the_interval(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[bool] = []
    monkeypatch.setattr(fork_update, "_refresh_cache", lambda: calls.append(True))
    fork_update._write_cache(checked_at=time.time())
    fork_update.start_background_check()
    assert fork_update._background_thread is None

    fork_update._write_cache(checked_at=time.time() - fork_update.CHECK_INTERVAL_SECONDS - 1)
    fork_update.start_background_check()
    assert fork_update._background_thread is not None
    fork_update._background_thread.join(timeout=2)
    assert calls == [True]


def test_refresh_writes_the_fork_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fork_update, "_fetch_latest_fork_version", lambda: "1.17.0")
    fork_update._refresh_cache()
    cache = json.loads(fork_update._CACHE_PATH.read_text(encoding="utf-8"))
    assert cache["latest_version"] == "1.17.0"
    assert isinstance(cache["checked_at"], float)


# --- where the install lives and what to run ----------------------------------


def _set_version(root: Path, version: str) -> None:
    (root / "strix").mkdir(exist_ok=True)
    (root / "strix" / "amberowl_version.py").write_text(
        f'VERSION = "{version}"\n', encoding="utf-8"
    )


def _checkout(tmp_path: Path, *, git_as_file: bool = False, version: str = "1.17.0") -> Path:
    root = tmp_path / "strix fork"  # a space, as on many Windows and macOS paths
    root.mkdir()
    (root / "pyproject.toml").write_text("[project]\nname='strix-agent'\n", encoding="utf-8")
    _set_version(root, version)
    if git_as_file:
        (root / ".git").write_text("gitdir: /elsewhere/.git/worktrees/x\n", encoding="utf-8")
    else:
        (root / ".git").mkdir()
    return root


@pytest.mark.parametrize("git_as_file", [False, True])
def test_checkout_root_finds_a_git_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, git_as_file: bool
) -> None:
    root = _checkout(tmp_path, git_as_file=git_as_file)
    monkeypatch.setattr(fork_update, "_package_root", lambda: root)
    assert fork_update.checkout_root() == root


def test_checkout_root_is_none_outside_a_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fork_update, "_package_root", lambda: tmp_path)
    assert fork_update.checkout_root() is None


def test_upgrade_command_for_a_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _checkout(tmp_path)
    monkeypatch.setattr(fork_update, "_package_root", lambda: root)
    assert fork_update.get_upgrade_command() == f'git -C "{root}" pull --ff-only'


FORK_SOURCE = "git+https://github.com/jakobkretz/amberowl.git"


@pytest.mark.parametrize(
    ("method", "expected"),
    [
        ("pipx", ["pipx", "install", FORK_SOURCE, "--force"]),
        (
            "uv",
            ["uv", "tool", "install", FORK_SOURCE, "--reinstall-package", "amberowl", "--force"],
        ),
        (
            "pip",
            [sys.executable, "-m", "pip", "install", "--upgrade", "--force-reinstall", FORK_SOURCE],
        ),
    ],
)
def test_upgrade_command_for_package_installs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str, expected: list[str]
) -> None:
    monkeypatch.setattr(fork_update, "_package_root", lambda: tmp_path)
    monkeypatch.setattr(fork_update, "get_install_method", lambda: method)
    assert fork_update._package_upgrade_argv() == expected
    assert fork_update.get_upgrade_command() == fork_update._as_typed(expected)


def _pipx_venv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> Path:
    venv = tmp_path / "pipx" / name
    venv.mkdir(parents=True)
    monkeypatch.setattr(fork_update.sys, "prefix", str(venv))
    return venv


@pytest.mark.parametrize("suffix", ["-dev", "_mine", "2", ""])
def test_pipx_suffix_is_read_from_the_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str
) -> None:
    venv = _pipx_venv(tmp_path, monkeypatch, f"amberowl{suffix}")
    meta = {"main_package": {"package": "amberowl", "suffix": suffix}}
    (venv / "pipx_metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    assert fork_update._pipx_suffix() == suffix


@pytest.mark.parametrize("package", ["amberowl", "strix-agent"])
def test_pipx_suffix_falls_back_to_the_venv_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, package: str
) -> None:
    _pipx_venv(tmp_path, monkeypatch, f"{package}-work")
    assert fork_update._pipx_suffix() == "-work"


@pytest.mark.parametrize("bad", ["; rm -rf ~", "--force --pip-args=x y", "a/b"])
def test_odd_suffixes_are_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    venv = _pipx_venv(tmp_path, monkeypatch, "strix-agent")
    meta = {"main_package": {"suffix": bad}}
    (venv / "pipx_metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    assert fork_update._pipx_suffix() == ""


def test_pipx_reinstall_keeps_the_users_suffix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pipx_venv(tmp_path, monkeypatch, "strix-agent-mine")
    monkeypatch.setattr(fork_update, "get_install_method", lambda: "pipx")
    assert fork_update._package_upgrade_argv() == [
        "pipx",
        "install",
        FORK_SOURCE,
        "--suffix=-mine",
        "--force",
    ]
    root = tmp_path / "strix fork"
    assert fork_update._reinstall_command(root) == fork_update._as_typed(
        ["pipx", "install", "--editable", str(root), "--suffix=-mine", "--force"]
    )


class _Package:
    def __init__(self, name: str, *requires: str) -> None:
        self.metadata = {"Name": name}
        self.requires = list(requires)


# Absolute on every system, or the program is not run.
_BIN = Path(sys.prefix).as_posix()


def _former_app(
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    *others: _Package,
    code: int = 0,
    has_pip: bool = True,
    has_uv: bool = True,
) -> list[list[str]]:
    """An environment that still has Qt. Returns the commands that were run."""
    ran: list[list[str]] = []

    def run(argv: list[str], **_: Any) -> subprocess.CompletedProcess[bytes]:
        ran.append(argv)
        return subprocess.CompletedProcess(argv, code)

    # After a git pull without a reinstall, amberowl's own entry still names Qt.
    own = _Package("amberowl", "PySide6-Essentials>=6.8; extra == 'app'")
    qt = _Package("PySide6_Essentials", "shiboken6==6.12.1")
    monkeypatch.setattr(fork_update, "get_install_method", lambda: method)
    monkeypatch.setattr(
        "importlib.util.find_spec", lambda name: object() if name != "pip" or has_pip else None
    )
    monkeypatch.setattr(
        "shutil.which", lambda name: None if name == "uv" and not has_uv else f"{_BIN}/{name}"
    )
    monkeypatch.setattr(
        "importlib.metadata.distributions", lambda **_: [own, qt, _Package("shiboken6"), *others]
    )
    monkeypatch.setattr(subprocess, "run", run)
    return ran


@pytest.mark.parametrize(
    ("method", "has_pip", "has_uv", "start"),
    [
        ("pipx", True, True, [sys.executable, "-I", "-m", "pip", "uninstall"]),
        ("pipx", False, True, [f"{_BIN}/uv", "pip", "uninstall", "--no-config", "--python"]),
        ("pipx", False, False, [f"{_BIN}/pipx", "runpip", "amberowl", "uninstall"]),
        ("uv", False, True, [f"{_BIN}/uv", "pip", "uninstall", "--no-config", "--python"]),
    ],
)
def test_the_packages_of_the_former_app_are_removed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    method: str,
    has_pip: bool,
    has_uv: bool,
    start: list[str],
) -> None:
    ran = _former_app(monkeypatch, method, has_pip=has_pip, has_uv=has_uv)
    fork_update.remove_app_window()
    (argv,) = ran
    assert argv[: len(start)] == start
    assert argv[-2:] == ["pyside6-essentials", "shiboken6"]
    said = capsys.readouterr()
    assert said.out == ""
    assert "Removing the packages of the former app window" in said.err


@pytest.mark.parametrize("method", ["pip", "binary"])
def test_an_environment_not_made_for_amberowl_is_left_alone(
    monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    ran = _former_app(monkeypatch, method)
    fork_update.remove_app_window()
    assert ran == []


def test_packages_that_something_else_needs_stay(monkeypatch: pytest.MonkeyPatch) -> None:
    ran = _former_app(monkeypatch, "pipx", _Package("other-tool", "PySide6_Essentials>=6"))
    fork_update.remove_app_window()
    assert ran == []


def test_without_the_former_app_nothing_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    ran = _former_app(monkeypatch, "pipx")
    monkeypatch.setattr("importlib.metadata.distributions", lambda **_: [_Package("amberowl")])
    fork_update.remove_app_window()
    assert ran == []


def test_a_failed_removal_names_the_command_and_is_not_tried_again(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ran = _former_app(monkeypatch, "uv", code=1, has_pip=False)
    fork_update.remove_app_window()
    fork_update.remove_app_window()
    assert len(ran) == 1
    assert capsys.readouterr().err.count("uv pip uninstall --no-config --python") == 1


def test_a_program_in_the_working_directory_is_never_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ran = _former_app(monkeypatch, "pipx", has_pip=False)
    monkeypatch.chdir(tmp_path)
    for folder in (Path.cwd(), Path()):
        monkeypatch.setattr("shutil.which", lambda name, folder=folder: str(folder / name))
        fork_update.remove_app_window()
    assert ran == []


def test_tidying_up_never_keeps_amberowl_from_starting(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(path: list[str]) -> Any:
        raise RuntimeError(path)

    _former_app(monkeypatch, "pipx")
    monkeypatch.setattr("importlib.metadata.distributions", broken)
    fork_update.remove_app_window()


def test_upgrade_command_for_a_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fork_update, "is_binary_install", lambda: True)
    command = fork_update.get_upgrade_command()
    assert "source" in command
    assert "https://github.com/jakobkretz/amberowl" in command


def test_notice_shows_fork_versions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _checkout(tmp_path)
    monkeypatch.setattr(fork_update, "_package_root", lambda: root)
    fork_update._write_cache(latest_version="1.17.0", checked_at=time.time())
    console = _console()
    fork_update.notify_update(console)
    text = console.export_text()
    assert "amberowl is available: 1.16.3 → 1.17.0" in text
    assert "1.17.0" in text
    assert "pull --ff-only" in text
    assert "strix-agent" not in text


# --- running the update in a checkout -----------------------------------------


class _Git:
    """Records git invocations and answers them like git would."""

    def __init__(self, branch: str = "main", pull_rc: int = 0, rev_rc: int = 0) -> None:
        self.branch = branch
        self.pull_rc = pull_rc
        self.rev_rc = rev_rc
        self.calls: list[list[str]] = []
        self.on_pull: Any = None

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert isinstance(argv, list)
        assert kwargs.get("shell") in (None, False)
        self.calls.append(argv)
        if "rev-parse" in argv:
            return subprocess.CompletedProcess(
                argv, self.rev_rc, stdout=f"{self.branch}\n", stderr="fatal: not a git repository"
            )
        if "config" in argv or "get-url" in argv:
            out = "origin" if "config" in argv else "https://github.com/usestrix/strix.git"
            return subprocess.CompletedProcess(argv, 0, stdout=f"{out}\n", stderr="")
        if "pull" in argv:
            if self.on_pull:
                self.on_pull()
            return subprocess.CompletedProcess(argv, self.pull_rc, stdout="", stderr="")
        raise AssertionError(f"unexpected command {argv}")


def _which_git(_name: str) -> str:
    return "/usr/bin/git"


def _which_none(_name: str) -> None:
    return None


def _with_git(monkeypatch: pytest.MonkeyPatch, git: _Git) -> None:
    monkeypatch.setattr(fork_update.shutil, "which", _which_git)
    monkeypatch.setattr(fork_update.subprocess, "run", git)


def test_checkout_update_pulls_main_fast_forward_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(tmp_path)
    git = _Git()
    _with_git(monkeypatch, git)
    console = _console()
    assert fork_update.run_checkout_update(console, root) is True
    assert git.calls[-1] == ["git", "-C", str(root), "pull", "--ff-only"]
    text = console.export_text()
    assert "restart" in text.lower()
    assert "reinstall" not in text.lower()


@pytest.mark.parametrize(
    ("branch", "shown"),
    [
        ("feat/something", "feat/something"),
        ("feature/main", "feature/main"),
        ("main-old", "main-old"),
        ("HEAD", "detached HEAD"),
    ],
)
def test_checkout_update_refuses_other_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, branch: str, shown: str
) -> None:
    root = _checkout(tmp_path)
    git = _Git(branch=branch)
    _with_git(monkeypatch, git)
    console = _console()
    assert fork_update.run_checkout_update(console, root) is False
    assert not any("pull" in call for call in git.calls)
    assert shown in console.export_text()


def test_checkout_update_shows_why_git_cannot_read_the_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(tmp_path)
    git = _Git(rev_rc=128)
    _with_git(monkeypatch, git)
    console = _console()
    assert fork_update.run_checkout_update(console, root) is False
    assert not any("pull" in call for call in git.calls)
    assert "not a git repository" in console.export_text()


def test_checkout_update_reports_a_failed_pull(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(tmp_path)
    _with_git(monkeypatch, _Git(pull_rc=1))
    console = _console()
    assert fork_update.run_checkout_update(console, root, "1.17.0") is False
    text = console.export_text().lower()
    assert "failed" in text
    assert "updated" not in text
    assert "restart" not in text


def test_checkout_update_when_git_cannot_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(tmp_path)
    monkeypatch.setattr(fork_update.shutil, "which", _which_git)

    def broken(*_: Any, **__: Any) -> Any:
        raise PermissionError("permission denied")

    monkeypatch.setattr(fork_update.subprocess, "run", broken)
    console = _console()
    assert fork_update.run_checkout_update(console, root) is False
    assert "permission denied" in console.export_text()


def test_checkout_update_notices_a_pull_from_the_wrong_remote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(tmp_path, version="1.16.3")
    _with_git(monkeypatch, _Git())
    console = _console()
    assert fork_update.run_checkout_update(console, root, "1.17.0") is False
    text = console.export_text()
    assert "usestrix/strix" in text
    assert "jakobkretz/amberowl" in text
    assert "restart" not in text.lower()


def test_checkout_update_reaches_the_new_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(tmp_path, version="1.16.3")
    git = _Git()
    git.on_pull = lambda: _set_version(root, "1.17.0")
    _with_git(monkeypatch, git)
    assert fork_update.run_checkout_update(_console(), root, "1.17.0") is True


def test_checkout_update_asks_for_reinstall_when_dependencies_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(tmp_path)
    git = _Git()
    git.on_pull = lambda: (root / "pyproject.toml").write_text("changed", encoding="utf-8")
    _with_git(monkeypatch, git)
    console = _console()
    monkeypatch.setattr(fork_update, "get_install_method", lambda: "pipx")
    assert fork_update.run_checkout_update(console, root) is True
    expected = fork_update._as_typed(["pipx", "install", "--editable", str(root), "--force"])
    assert expected in console.export_text()


@pytest.mark.parametrize(
    ("added", "asks"),
    [
        ("dependencies = ['rich']\n", True),
        ("[project.scripts]\nnew = 'strix:main'\n", True),
        ("[tool.hatch.build]\nhooks = {}\n", True),
        ("[project.optional-dependencies]\napp = ['PySide6']\n", False),
        ("[tool.mypy]\nstrict = true\n", False),
    ],
)
def test_only_what_is_installed_asks_for_a_reinstall(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, added: str, *, asks: bool
) -> None:
    root = _checkout(tmp_path)
    project = root / "pyproject.toml"
    git = _Git()
    before = project.read_text(encoding="utf-8")
    git.on_pull = lambda: project.write_text(before + added, encoding="utf-8")
    _with_git(monkeypatch, git)
    console = _console()
    assert fork_update.run_checkout_update(console, root) is True
    assert ("reinstall with" in console.export_text()) is asks


def test_paths_with_brackets_are_printed_as_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "[work]" / "strix"
    root.mkdir(parents=True)
    (root / "pyproject.toml").write_text("", encoding="utf-8")
    (root / ".git").mkdir()
    monkeypatch.setattr(fork_update, "_package_root", lambda: root)
    fork_update._write_cache(latest_version="1.17.0", checked_at=time.time())
    console = _console()
    fork_update.notify_update(console)
    assert "[work]" in console.export_text()


def test_checkout_update_without_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _checkout(tmp_path)
    monkeypatch.setattr(fork_update.shutil, "which", _which_none)

    def no_run(*_: Any, **__: Any) -> Any:
        raise AssertionError("must not run anything without git")

    monkeypatch.setattr(fork_update.subprocess, "run", no_run)
    assert fork_update.run_checkout_update(_console(), root) is False


# --- interactive prompt and `strix --update` ----------------------------------


def _forbid_upstream(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_: Any, **__: Any) -> Any:
        raise AssertionError("upstream update path must not run in the fork")

    monkeypatch.setattr(update_check, "_download_and_replace", forbidden)
    monkeypatch.setattr(update_check, "run_package_upgrade", forbidden)
    monkeypatch.setattr(update_check, "_fetch_latest_version", forbidden)


def _tty(monkeypatch: pytest.MonkeyPatch, answer: str) -> None:
    monkeypatch.setattr(fork_update.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(fork_update.sys.stdout, "isatty", lambda: True)

    def ask(*_args: object, **_kwargs: object) -> str:
        return answer

    monkeypatch.setattr(fork_update.Prompt, "ask", ask)


def test_prompt_yes_in_a_checkout_pulls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _checkout(tmp_path)
    monkeypatch.setattr(fork_update, "_package_root", lambda: root)
    fork_update._write_cache(latest_version="1.17.0", checked_at=time.time())
    _forbid_upstream(monkeypatch)
    _tty(monkeypatch, "y")
    git = _Git()
    _with_git(monkeypatch, git)
    assert fork_update.prompt_update_if_available(_console()) is True
    assert ["git", "-C", str(root), "pull", "--ff-only"] in git.calls


def test_binary_inside_a_checkout_never_runs_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(tmp_path)
    monkeypatch.setattr(fork_update, "_package_root", lambda: root)
    monkeypatch.setattr(fork_update, "is_binary_install", lambda: True)
    monkeypatch.setattr(fork_update, "_fetch_latest_fork_version", lambda: "1.17.0")
    _forbid_upstream(monkeypatch)

    def no_run(*_: Any, **__: Any) -> Any:
        raise AssertionError("a binary install must not run git")

    monkeypatch.setattr(fork_update.subprocess, "run", no_run)
    console = _console()
    assert fork_update.self_update(console) is False
    assert "install from source" in console.export_text()


class _Installer:
    """Stands in for pipx/uv/pip and the version probe afterwards."""

    def __init__(self, rc: int = 0, installed: str = "1.17.0") -> None:
        self.rc = rc
        self.installed = installed
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert isinstance(argv, list)
        assert kwargs.get("shell") in (None, False)
        self.calls.append(argv)
        if "-c" in argv:
            assert "-I" in argv
            return subprocess.CompletedProcess(argv, 0, stdout=f"{self.installed}\n", stderr="")
        return subprocess.CompletedProcess(argv, self.rc, stdout="", stderr="")


def _package_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, installer: _Installer
) -> None:
    monkeypatch.setattr(fork_update.sys, "platform", "linux")  # Windows only shows the command
    monkeypatch.setattr(fork_update, "_package_root", lambda: tmp_path)
    monkeypatch.setattr(fork_update, "get_install_method", lambda: "pipx")
    monkeypatch.setattr(fork_update.subprocess, "run", installer)
    _forbid_upstream(monkeypatch)


def test_prompt_yes_reinstalls_a_package_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    installer = _Installer()
    _package_install(tmp_path, monkeypatch, installer)
    fork_update._write_cache(latest_version="1.17.0", checked_at=time.time())
    _tty(monkeypatch, "y")
    assert fork_update.prompt_update_if_available(_console()) is True
    assert installer.calls[0] == ["pipx", "install", FORK_SOURCE, "--force"]


def test_package_update_reports_a_failed_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _package_install(tmp_path, monkeypatch, _Installer(rc=1))
    console = _console()
    assert fork_update.run_package_update(console, "1.17.0") is False
    text = console.export_text().lower()
    assert "failed" in text
    assert "restart" not in text


def test_package_update_checks_the_installed_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _package_install(tmp_path, monkeypatch, _Installer(installed="1.16.3"))
    console = _console()
    assert fork_update.run_package_update(console, "1.17.0") is False
    assert "1.16.3" in console.export_text()


def test_package_update_when_the_tool_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _package_install(tmp_path, monkeypatch, _Installer())

    def missing(*_: Any, **__: Any) -> Any:
        raise FileNotFoundError("pipx")

    monkeypatch.setattr(fork_update.subprocess, "run", missing)
    console = _console()
    assert fork_update.run_package_update(console, "1.17.0") is False
    assert "manually" in console.export_text()


def test_windows_package_install_only_prints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _package_install(tmp_path, monkeypatch, _Installer())

    def no_run(*_: Any, **__: Any) -> Any:
        raise AssertionError("a running strix.exe is locked on Windows")

    monkeypatch.setattr(fork_update.subprocess, "run", no_run)
    monkeypatch.setattr(fork_update.sys, "platform", "win32")
    console = _console()
    assert fork_update._apply_update(console, "1.17.0") is False
    assert "close amberowl first" in console.export_text()


@pytest.mark.parametrize("method", ["uv", "pip"])
def test_uv_and_pip_installs_are_reinstalled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    installer = _Installer()
    _package_install(tmp_path, monkeypatch, installer)
    monkeypatch.setattr(fork_update, "get_install_method", lambda: method)
    assert fork_update.run_package_update(_console(), "1.17.0") is True
    assert installer.calls[0] == fork_update._package_upgrade_argv()


def test_self_update_reinstalls_a_package_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    installer = _Installer()
    _package_install(tmp_path, monkeypatch, installer)
    monkeypatch.setattr(fork_update, "_fetch_latest_fork_version", lambda: "1.17.0")
    assert fork_update.self_update(_console()) is True
    assert installer.calls[0][:2] == ["pipx", "install"]


def test_prompt_yes_for_a_binary_only_prints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fork_update, "_package_root", lambda: tmp_path)
    monkeypatch.setattr(fork_update, "is_binary_install", lambda: True)
    fork_update._write_cache(latest_version="1.17.0", checked_at=time.time())
    _forbid_upstream(monkeypatch)
    _tty(monkeypatch, "y")

    def no_run(*_: Any, **__: Any) -> Any:
        raise AssertionError("a binary install must not run anything")

    monkeypatch.setattr(fork_update.subprocess, "run", no_run)
    assert fork_update.prompt_update_if_available(_console()) is False


def test_prompt_skip_remembers_the_version(monkeypatch: pytest.MonkeyPatch) -> None:
    fork_update._write_cache(latest_version="1.17.0", checked_at=time.time())
    _tty(monkeypatch, "s")
    assert fork_update.prompt_update_if_available(_console()) is False
    assert fork_update.get_available_update() is None


def test_self_update_when_current(monkeypatch: pytest.MonkeyPatch) -> None:
    _forbid_upstream(monkeypatch)
    monkeypatch.setattr(fork_update, "_fetch_latest_fork_version", lambda: "1.16.3")
    console = _console()
    assert fork_update.self_update(console) is True
    assert "latest" in console.export_text()


def test_self_update_pulls_a_newer_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _checkout(tmp_path)
    monkeypatch.setattr(fork_update, "_package_root", lambda: root)
    monkeypatch.setattr(fork_update, "_fetch_latest_fork_version", lambda: "1.17.0")
    _forbid_upstream(monkeypatch)
    git = _Git()
    _with_git(monkeypatch, git)
    assert fork_update.self_update(_console()) is True
    assert ["git", "-C", str(root), "pull", "--ff-only"] in git.calls


def test_self_update_when_the_check_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _forbid_upstream(monkeypatch)
    monkeypatch.setattr(fork_update, "_fetch_latest_fork_version", lambda: None)
    console = _console()
    assert fork_update.self_update(console) is False
    assert "could not" in console.export_text().lower()


def test_self_update_reports_a_failed_pull(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _checkout(tmp_path, version="1.16.3")
    monkeypatch.setattr(fork_update, "_package_root", lambda: root)
    monkeypatch.setattr(fork_update, "_fetch_latest_fork_version", lambda: "1.17.0")
    _with_git(monkeypatch, _Git(pull_rc=1))
    assert fork_update.self_update(_console()) is False


def test_cli_and_main_use_the_fork_updater() -> None:
    # strix.interface re-exports a main() function, so load the module itself.
    main = importlib.import_module("strix.interface.main")
    assert cli_args.self_update is fork_update.self_update
    assert main.notify_update is fork_update.notify_update
    assert main.prompt_update_if_available is fork_update.prompt_update_if_available
    assert main.start_background_check is fork_update.start_background_check


@pytest.mark.parametrize(("result", "code"), [(True, 0), (False, 1)])
def test_update_flag_exit_code(monkeypatch: pytest.MonkeyPatch, result: bool, code: int) -> None:
    monkeypatch.setattr(cli_args, "self_update", lambda: result)
    monkeypatch.setattr(cli_args.sys, "argv", ["strix", "--update"])
    with pytest.raises(SystemExit) as exc:
        cli_args.parse_arguments()
    assert exc.value.code == code


# --- guard against upstream syncs re-adding upstream update notices -----------


def test_only_allowed_imports_from_the_upstream_update_module() -> None:
    allowed: dict[str, set[str] | None] = {
        "strix/interface/main.py": {"is_binary_install", "restart_after_update"},
        "strix/interface/doctor.py": {"restart_env"},
        "strix/interface/fork_update.py": None,  # may import helpers
    }
    module = "strix.interface.update_check"
    offenders: list[str] = []
    for path in (REPO_ROOT / "strix").rglob("*.py"):
        rel = path.relative_to(REPO_ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if any(alias.name == module for alias in node.names):
                    offenders.append(f"{rel}: import {module}")
                continue
            if not isinstance(node, ast.ImportFrom):
                if isinstance(node, ast.Constant) and node.value == module:
                    offenders.append(f"{rel}: dynamic import of {module}")
                continue
            parent = (node.module or "") if node.level == 0 else f".{node.module or ''}"
            names = {alias.name for alias in node.names}
            if parent in {"strix.interface", "."} and "update_check" in names:
                offenders.append(f"{rel}: imports the update_check module")
                continue
            if parent not in {module, ".update_check"}:
                continue
            if rel not in allowed:
                offenders.append(f"{rel}: {sorted(names)}")
                continue
            permitted = allowed[rel]
            if permitted is not None and not names <= permitted:
                offenders.append(f"{rel}: {sorted(names - permitted)}")
    assert offenders == []


@pytest.mark.parametrize("suffix", ["", "-dev"])
def test_the_install_from_before_the_new_name_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str
) -> None:
    monkeypatch.setattr(fork_update.sys, "platform", "linux")
    monkeypatch.setattr(fork_update, "get_install_method", lambda: "pipx")
    venv = _pipx_venv(tmp_path, monkeypatch, f"amberowl{suffix}")
    assert fork_update.former_install() == ""
    apps = venv.with_name(f"strix-agent{suffix}") / "bin"
    apps.mkdir(parents=True)
    # Upstream's own install, which has to stay.
    (apps / "strix").touch()
    assert fork_update.former_install() == ""
    (apps / "amberowl").touch()
    assert fork_update.former_install() == f"pipx uninstall strix-agent{suffix}"
    monkeypatch.setattr(fork_update.sys, "platform", "win32")
    assert fork_update.former_install() == ""


def test_the_former_install_does_not_offer_to_remove_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fork_update, "get_install_method", lambda: "pipx")
    venv = _pipx_venv(tmp_path, monkeypatch, "strix-agent")
    (venv / "bin").mkdir()
    (venv / "bin" / "amberowl").touch()
    assert fork_update.former_install() == ""


def test_the_version_is_found_under_the_former_name(monkeypatch: pytest.MonkeyPatch) -> None:
    def lookup(name: str) -> str:
        if name == "amberowl":
            raise PackageNotFoundError(name)
        return "1.8.1"

    monkeypatch.setattr(amberowl_version, "version", lookup)
    assert amberowl_version.installed_version() == "1.8.1"


@pytest.mark.parametrize(
    ("platform", "typed"),
    [("win32", 'pip install "C:/my files"'), ("linux", "pip install 'C:/my files'")],
)
def test_a_command_is_quoted_for_the_shell_of_this_computer(
    monkeypatch: pytest.MonkeyPatch, platform: str, typed: str
) -> None:
    monkeypatch.setattr(fork_update.sys, "platform", platform)
    assert fork_update._as_typed(["pip", "install", "C:/my files"]) == typed
