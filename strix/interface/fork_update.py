# Part of amberowl, © 2026 Jakob Kretz.
# Contains code from Strix, © 2025 OmniSecure Inc. (Apache-2.0), modified.
"""Update notice and ``strix --update`` for this fork.

The upstream module :mod:`strix.interface.update_check` compares the upstream
version with PyPI and GitHub releases of usestrix/strix and would offer to
replace the fork with upstream Strix. This module offers the same entry points
for the fork instead:

- the latest ``VERSION`` is read from ``strix/amberowl_version.py`` on the
  fork's ``main`` branch (one anonymous GET, at most once per 24 h, nothing
  about the machine or a scan is sent);
- the result is cached in its own file, so an upstream install on the same
  machine and this fork never read each other's cache;
- an install from a git checkout (the documented way) is updated with
  ``git pull --ff-only`` on ``main``, which refuses to overwrite local changes
  or diverged history; anything else only gets the command to run.

``update_check.py`` stays as upstream ships it, so upstream syncs do not
conflict; this module reuses its environment and version helpers.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import logging
import os
import re
import shlex
import shutil
import subprocess  # nosec B404
import sys
import sysconfig
import threading
import time
import tomllib
from pathlib import Path
from typing import cast

import requests
from rich.console import Console
from rich.markup import escape
from rich.prompt import Prompt

import strix
from strix.amberowl_version import FORMER_PACKAGE, PACKAGE, VERSION
from strix.interface.branding import command as installed_command
from strix.interface.update_check import (
    CHECK_INTERVAL_SECONDS,
    REQUEST_TIMEOUT_SECONDS,
    _is_disabled,  # pyright: ignore[reportPrivateUsage]
    _is_newer,  # pyright: ignore[reportPrivateUsage]
    get_install_method,
    is_binary_install,
)


logger = logging.getLogger(__name__)

FORK_REPO = "jakobkretz/amberowl"
FORK_GIT_URL = f"https://github.com/{FORK_REPO}.git"
FORK_VERSION_URL = f"https://raw.githubusercontent.com/{FORK_REPO}/main/strix/amberowl_version.py"
_MAX_BYTES = 8 * 1024
_REMOTE_RE = re.compile(r'^VERSION = "(\d+\.\d+\.\d+)"\r?$', re.MULTILINE)
_CACHE_PATH = Path.home() / ".strix" / "fork-update-check.json"
_MAIN_BRANCH = "main"
_SUFFIX_RE = re.compile(r"^[\w.-]*$")
_GIT_INFO_TIMEOUT_SECONDS = 10
_UNINSTALL_TIMEOUT_SECONDS = 120
_APP_PACKAGES = ("pyside6-essentials", "shiboken6")

_cache_lock = threading.Lock()

_background_thread: threading.Thread | None = None


def _fetch_latest_fork_version() -> str | None:
    """The ``VERSION`` published on the fork's main branch, or None."""
    try:
        with requests.get(
            FORK_VERSION_URL, timeout=REQUEST_TIMEOUT_SECONDS, stream=True
        ) as response:
            response.raise_for_status()
            body = b""
            for chunk in response.iter_content(chunk_size=1024):
                body += chunk
                if len(body) > _MAX_BYTES:
                    return None
        match = _REMOTE_RE.search(body.decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001
        logger.debug("fork update check failed", exc_info=True)
        return None
    if match is None:
        # The file was fetched but no longer has the expected line: the check
        # stays broken until this module is updated, so say so.
        logger.warning("no VERSION line found at %s", FORK_VERSION_URL)
        return None
    return match.group(1)


def _read_cache() -> dict[str, object]:
    try:
        with _CACHE_PATH.open(encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return cast("dict[str, object]", data) if isinstance(data, dict) else {}


def _write_cache(**fields: object) -> bool:
    """Merge ``fields`` into the cache file. False when it could not be written."""
    with _cache_lock:
        try:
            cache = _read_cache()
            cache.update(fields)
            _CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
            # Write a sibling file and swap it in, so a reader never sees half a file.
            tmp = _CACHE_PATH.with_name(f"{_CACHE_PATH.name}.{os.getpid()}.tmp")
            tmp.write_text(json.dumps(cache), encoding="utf-8")
            tmp.replace(_CACHE_PATH)
        except OSError:
            logger.debug("could not write the fork update cache", exc_info=True)
            return False
    return True


def skip_version(version: str) -> bool:
    """Do not ask again for this version; a newer one still notifies."""
    return _write_cache(skipped_version=version)


def _refresh_cache() -> None:
    latest = _fetch_latest_fork_version()
    # Record the attempt even when it failed, so an offline machine asks once
    # a day instead of on every start.
    if latest:
        _write_cache(latest_version=latest, checked_at=time.time())
    else:
        _write_cache(checked_at=time.time())


def start_background_check() -> None:
    """Refresh the cached fork version in a daemon thread, at most once per 24 h."""
    global _background_thread  # noqa: PLW0603
    if _is_disabled():
        return
    checked_at = _read_cache().get("checked_at")
    if isinstance(checked_at, int | float) and time.time() - checked_at < CHECK_INTERVAL_SECONDS:
        return
    _background_thread = threading.Thread(target=_refresh_cache, daemon=True)
    _background_thread.start()


def get_available_update(*, respect_skip: bool = True) -> str | None:
    """The newer fork version from the cache, or None."""
    if _is_disabled():
        return None
    if _background_thread is not None:
        _background_thread.join(timeout=0.2)
    cache = _read_cache()
    latest = cache.get("latest_version")
    if not isinstance(latest, str) or not _is_newer(latest, VERSION):
        return None
    if respect_skip and cache.get("skipped_version") == latest:
        return None
    return latest


def _package_root() -> Path:
    return Path(strix.__file__).resolve().parents[1]


def checkout_root() -> Path | None:
    """The git checkout this strix runs from (an editable install), or None."""
    root = _package_root()
    # A worktree's .git is a file, so test for existence, not for a directory.
    if (root / ".git").exists() and (root / "pyproject.toml").is_file():
        return root
    return None


def _pipx_suffix() -> str:
    """The ``--suffix`` this strix was installed with by pipx, "" without one.

    pipx names the venv ``amberowl<suffix>`` and records the suffix in
    ``pipx_metadata.json``; whatever the user chose is kept on reinstall.
    """
    venv = Path(sys.prefix)
    suffix: object = None
    try:
        meta = json.loads((venv / "pipx_metadata.json").read_text(encoding="utf-8"))
        suffix = meta["main_package"]["suffix"]
    except (OSError, ValueError, KeyError, TypeError):
        for name in (PACKAGE, FORMER_PACKAGE):
            if venv.name.startswith(name):
                suffix = venv.name[len(name) :]
    if isinstance(suffix, str) and _SUFFIX_RE.match(suffix):
        return suffix
    return ""


def former_install() -> str:
    """The command that removes the pipx install from before the package was renamed.

    It is left unused: pipx installs a package with a new name beside the old one.
    """
    if sys.platform == "win32":
        # pipx copies the commands there, and removing the old copies takes the new ones along.
        return ""
    if get_install_method() != "pipx" or not Path(sys.prefix).name.startswith(PACKAGE):
        return ""
    former = Path(sys.prefix).with_name(f"{FORMER_PACKAGE}{_pipx_suffix()}")
    # Upstream's own install has the same name, but no amberowl command.
    if not (former / "bin" / "amberowl").exists():
        return ""
    return shlex.join(["pipx", "uninstall", former.name])


def _pipx_install(*args: str) -> list[str]:
    suffix = _pipx_suffix()
    return ["pipx", "install", *args, *([f"--suffix={suffix}"] if suffix else []), "--force"]


def _as_typed(argv: list[str]) -> str:
    """A command for the shell of this computer. cmd.exe does not know single quotes."""
    return subprocess.list2cmdline(argv) if sys.platform == "win32" else shlex.join(argv)


def _plain_name(requirement: str) -> str:
    return re.sub(r"[-_.]+", "-", requirement).lower()


def _app_window_is_left() -> bool:
    """Whether Qt is installed in this environment and nothing but amberowl asked for it."""
    packages = {
        _plain_name(package.metadata["Name"] or ""): package.requires or []
        for package in importlib.metadata.distributions(path=[sysconfig.get_path("purelib")])
    }
    return _APP_PACKAGES[0] in packages and not any(
        _plain_name(needed).startswith(("pyside6", "shiboken6"))
        for name, requires in packages.items()
        if name not in {PACKAGE, FORMER_PACKAGE, *_APP_PACKAGES}
        for needed in requires
    )


def _program(name: str) -> str | None:
    """The full path of a program, never one from the working directory.

    That can be the code under test, and Windows looks there first.
    """
    found = shutil.which(name)
    if found is None or not Path(found).is_absolute() or Path(found).parent == Path.cwd():
        return None
    return found


def _uninstall_argv(method: str) -> list[str] | None:
    if importlib.util.find_spec("pip") is not None:
        return [sys.executable, "-I", "-m", "pip", "uninstall", "--yes", *_APP_PACKAGES]
    # An environment that uv made has no pip. pipx can use uv too, and may bring its own.
    if uv := _program("uv"):
        return [
            *(uv, "pip", "uninstall", "--no-config", "--python", sys.executable),
            *_APP_PACKAGES,
        ]
    if method == "pipx" and (pipx := _program("pipx")):
        return [pipx, "runpip", Path(sys.prefix).name, "uninstall", "--yes", *_APP_PACKAGES]
    return None


def _remove_app_window() -> None:
    method = get_install_method()
    if method not in ("pipx", "uv") or not _app_window_is_left():
        return
    if _read_cache().get("app_window_kept") == sys.prefix:
        return
    argv = _uninstall_argv(method)
    if argv is None:
        return
    # Not stdout, which can be read by another program.
    console = Console(stderr=True, soft_wrap=True, highlight=False)
    console.print("[dim]Removing the packages of the former app window...[/]")
    try:
        done = subprocess.run(  # noqa: S603  # nosec B603
            argv,
            capture_output=True,
            check=False,
            cwd=Path.home(),
            timeout=_UNINSTALL_TIMEOUT_SECONDS,
        )
        removed = done.returncode == 0
    except (OSError, subprocess.SubprocessError):
        removed = False
    if not removed:
        # Tried once: they only take space, and the next start should not wait again.
        _write_cache(app_window_kept=sys.prefix)
        console.print(
            "[dim]That did not work. They only take space; to remove them, run:[/] "
            f"[#60a5fa]{escape(_as_typed(argv))}[/]"
        )


def remove_app_window() -> None:
    """Remove what the window of ``amberowl app`` (1.44 to 1.46) needed.

    pipx installs an update over the old packages and leaves these behind. Only for an
    environment made for amberowl: in any other one they can belong to something else.
    """
    try:
        _remove_app_window()
    except Exception:  # noqa: BLE001 - tidying up must never keep a scan from starting
        logger.debug("could not remove the packages of the app window", exc_info=True)


def _package_upgrade_argv() -> list[str]:
    """Reinstall this fork from its repository with the tool that installed it."""
    source = f"git+{FORK_GIT_URL}"
    method = get_install_method()
    if method == "pipx":
        return _pipx_install(source)
    # The package keeps upstream's version number, so uv and pip would call
    # the fork "already satisfied" without an explicit reinstall.
    if method == "uv":
        return ["uv", "tool", "install", source, "--reinstall-package", PACKAGE, "--force"]
    return [sys.executable, "-m", "pip", "install", "--upgrade", "--force-reinstall", source]


def get_upgrade_command() -> str:
    if is_binary_install():
        return f"install from source, see https://github.com/{FORK_REPO}#quick-install"
    root = checkout_root()
    if root is not None:
        return f'git -C "{root}" pull --ff-only'
    return _as_typed(_package_upgrade_argv())


def _reinstall_command(root: Path) -> str:
    method = get_install_method()
    if method == "pipx":
        return _as_typed(_pipx_install("--editable", str(root)))
    if method == "uv":
        return _as_typed(["uv", "tool", "install", "--editable", str(root), "--force"])
    return _as_typed([sys.executable, "-m", "pip", "install", "--editable", str(root)])


def notify_update(console: Console) -> None:
    latest = get_available_update()
    if not latest:
        return
    console.print(
        f"[#eab308]A new version of amberowl is available:[/] "
        f"[dim]{VERSION}[/] [dim]→[/] [bold #22c55e]{latest}[/]"
        f"  [dim]·[/]  [#60a5fa]{escape(get_upgrade_command())}[/]",
        soft_wrap=True,
    )
    console.print()


def _installed_parts(root: Path) -> object:
    """What an editable install took from ``pyproject.toml``.

    Extras and settings of development tools change without a need to reinstall.
    """
    try:
        text = (root / "pyproject.toml").read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return text
    project = {**data.get("project", {})}
    project.pop("optional-dependencies", None)
    return project, data.get("build-system"), data.get("tool", {}).get("hatch")


def _local_fork_version(root: Path) -> str | None:
    """The VERSION in the checkout's files, as they are after a pull."""
    try:
        text = (root / "strix" / "amberowl_version.py").read_text(encoding="utf-8")
    except OSError:
        return None
    match = _REMOTE_RE.search(text)
    return match.group(1) if match else None


def _git_output(root: Path, *args: str) -> str:
    """stdout of a read-only git command in ``root``, or "" when it fails."""
    try:
        result = subprocess.run(  # noqa: S603  # nosec B603 B607
            ["git", "-C", str(root), *args],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
            timeout=_GIT_INFO_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def _on_main_branch(console: Console, root: Path, command: str) -> bool:
    """True when git runs and the checkout is on main; explains otherwise."""
    if shutil.which("git") is None:
        console.print("[bold red]git was not found;[/] update the checkout by hand.")
        return False
    try:
        branch = subprocess.run(  # noqa: S603  # nosec B603 B607
            ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
            timeout=_GIT_INFO_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        console.print(f"[bold red]Could not run git:[/] {escape(str(exc))}", soft_wrap=True)
        return False
    if branch.returncode != 0:
        console.print(
            f"[bold red]git could not read the checkout:[/] {escape(branch.stderr.strip())}",
            soft_wrap=True,
        )
        return False
    current = branch.stdout.strip()
    if current != _MAIN_BRANCH:
        where = "a detached HEAD" if current == "HEAD" else f"branch {escape(current)}"
        console.print(
            f"[#eab308]The checkout is on {where}, not {_MAIN_BRANCH};[/] "
            f"switch to {_MAIN_BRANCH} and run [#60a5fa]{command}[/] yourself.",
            soft_wrap=True,
        )
        return False
    return True


def run_checkout_update(console: Console, root: Path, latest: str | None = None) -> bool:
    """Fast-forward the checkout's main branch to ``latest``. True when it got there."""
    command = escape(f'git -C "{root}" pull --ff-only')
    if not _on_main_branch(console, root, command):
        return False

    before = _installed_parts(root)
    console.print(f"[dim]Running[/] [#60a5fa]{command}[/]", soft_wrap=True)
    try:
        # No timeout: git may ask for credentials or take long on a slow link.
        result = subprocess.run(  # noqa: S603  # nosec B603 B607
            ["git", "-C", str(root), "pull", "--ff-only"],  # noqa: S607
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        console.print(f"[bold red]Could not run git:[/] {escape(str(exc))}", soft_wrap=True)
        return False
    if result.returncode != 0:
        console.print(
            f"[bold red]git pull failed[/] [dim](exit code {result.returncode}; see git's "
            f"output above).[/] Fix the cause and run [#60a5fa]{command}[/]",
            soft_wrap=True,
        )
        return False
    if _installed_parts(root) != before:
        console.print(
            "[#eab308]Dependencies changed;[/] reinstall with "
            f"[#60a5fa]{escape(_reinstall_command(root))}[/]",
            soft_wrap=True,
        )
    now = _local_fork_version(root)
    if latest is not None and now != latest:
        remote = _git_output(root, "config", f"branch.{_MAIN_BRANCH}.remote") or "origin"
        url = _git_output(root, "remote", "get-url", remote) or "unknown"
        console.print(
            f"[#eab308]git pull finished, but the checkout is at fork {now or 'unknown'}, "
            f"not {latest}.[/] {_MAIN_BRANCH} pulls from {escape(remote)} "
            f"({escape(url)}); point it at {FORK_GIT_URL} to get fork updates.",
            soft_wrap=True,
        )
        return False
    console.print("[#22c55e]✓ amberowl updated — restart it to use the new version[/]")
    return True


def _installed_fork_version() -> str | None:
    """VERSION of the installed package, read in a fresh interpreter."""
    try:
        result = subprocess.run(  # nosec B603
            # -I: ignore the working directory, so a checkout there cannot answer.
            [
                sys.executable,
                "-I",
                "-c",
                "from strix.amberowl_version import VERSION as v; print(v)",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=_GIT_INFO_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip() or None if result.returncode == 0 else None


def run_package_update(console: Console, latest: str) -> bool:
    """Reinstall the fork with pipx, uv or pip. True when ``latest`` is installed."""
    argv = _package_upgrade_argv()
    command = escape(_as_typed(argv))
    console.print(f"[dim]Running[/] [#60a5fa]{command}[/]", soft_wrap=True)
    try:
        result = subprocess.run(argv, check=False)  # noqa: S603  # nosec B603
    except (OSError, subprocess.SubprocessError) as exc:
        console.print(
            f"[bold red]Could not run it:[/] {escape(str(exc))}. Run it manually: "
            f"[#60a5fa]{command}[/]",
            soft_wrap=True,
        )
        return False
    if result.returncode != 0:
        console.print(
            f"[bold red]Update failed[/] [dim](exit code {result.returncode}; see the "
            f"output above).[/] Run it manually: [#60a5fa]{command}[/]",
            soft_wrap=True,
        )
        return False
    installed = _installed_fork_version()
    if installed != latest:
        console.print(
            f"[#eab308]The install finished, but amberowl reports "
            f"{installed or 'unknown'}, not {latest}.[/] "
            f"Check with [#60a5fa]{installed_command()} --version[/].",
            soft_wrap=True,
        )
        return False
    console.print("[#22c55e]✓ amberowl updated — restart it to use the new version[/]")
    return True


def _apply_update(console: Console, latest: str) -> bool:
    root = checkout_root()
    if root is not None and not is_binary_install():
        return run_checkout_update(console, root, latest)
    if is_binary_install() or sys.platform == "win32":
        # Windows keeps a running strix.exe locked, so a reinstall from inside
        # strix would fail; the user runs the command after closing strix.
        note = " (close amberowl first)" if sys.platform == "win32" else ""
        console.print(
            f"[#eab308]Update amberowl with{note}:[/] [#60a5fa]{escape(get_upgrade_command())}[/]",
            soft_wrap=True,
        )
        return False
    return run_package_update(console, latest)


def prompt_update_if_available(console: Console) -> bool:
    """Offer an update before a scan starts. True if strix was updated."""
    latest = get_available_update()
    if not latest or not sys.stdin.isatty() or not sys.stdout.isatty():
        return False
    console.print()
    console.print(
        f"[#eab308]A new version of amberowl is available:[/] "
        f"[dim]{VERSION}[/] [dim]→[/] [bold #22c55e]{latest}[/]"
    )
    console.print(
        "[dim]  y — update now    n — not now (ask again next run)    s — skip this version[/]"
    )
    choice = Prompt.ask("Update amberowl?", choices=["y", "n", "s"], default="n")
    console.print()
    if choice == "s":
        if not skip_version(latest):
            console.print("[dim]Could not save the choice; you will be asked again.[/]")
        return False
    if choice != "y":
        return False
    return _apply_update(console, latest)


def self_update(console: Console | None = None, version: str | None = None) -> bool:
    """``strix --update``: check the fork now and update a checkout.

    Returns True when strix is up to date afterwards. ``version`` is accepted
    for signature compatibility with the upstream function and ignored.
    """
    del version
    console = console or Console()
    latest = _fetch_latest_fork_version()
    if latest is None:
        console.print(
            "[bold red]Could not determine the latest fork version[/] "
            f"[dim](network, or {FORK_VERSION_URL} unreachable).[/]",
            soft_wrap=True,
        )
        return False
    _write_cache(latest_version=latest, checked_at=time.time())
    if not _is_newer(latest, VERSION):
        console.print(f"[#22c55e]amberowl {VERSION} is already the latest version.[/]")
        return True
    console.print(
        f"[#eab308]Updating amberowl:[/] [dim]{VERSION}[/] [dim]→[/] [bold #22c55e]{latest}[/]"
    )
    return _apply_update(console, latest)
