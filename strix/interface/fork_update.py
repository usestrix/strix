"""Update notice and ``strix --update`` for this fork.

The upstream module :mod:`strix.interface.update_check` compares the upstream
version with PyPI and GitHub releases of usestrix/strix and would offer to
replace the fork with upstream Strix. This module offers the same entry points
for the fork instead:

- the latest ``FORK_VERSION`` is read from ``strix/fork_version.py`` on the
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

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess  # nosec B404
import sys
import threading
import time
from pathlib import Path
from typing import cast

import requests
from rich.console import Console
from rich.markup import escape
from rich.prompt import Prompt

import strix
from strix.fork_version import FORK_VERSION
from strix.interface.update_check import (
    CHECK_INTERVAL_SECONDS,
    REQUEST_TIMEOUT_SECONDS,
    _is_disabled,  # pyright: ignore[reportPrivateUsage]
    _is_newer,  # pyright: ignore[reportPrivateUsage]
    get_install_method,
    is_binary_install,
)


logger = logging.getLogger(__name__)

FORK_REPO = "jakobkretz/strix-fork"
FORK_GIT_URL = f"https://github.com/{FORK_REPO}.git"
FORK_VERSION_URL = f"https://raw.githubusercontent.com/{FORK_REPO}/main/strix/fork_version.py"
_MAX_BYTES = 8 * 1024
_REMOTE_RE = re.compile(r'^FORK_VERSION = "(\d+\.\d+\.\d+)"\r?$', re.MULTILINE)
_CACHE_PATH = Path.home() / ".strix" / "fork-update-check.json"
_MAIN_BRANCH = "main"
_GIT_INFO_TIMEOUT_SECONDS = 10

_cache_lock = threading.Lock()

_background_thread: threading.Thread | None = None


def _fetch_latest_fork_version() -> str | None:
    """The ``FORK_VERSION`` published on the fork's main branch, or None."""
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
        logger.warning("no FORK_VERSION line found at %s", FORK_VERSION_URL)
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
    if not isinstance(latest, str) or not _is_newer(latest, FORK_VERSION):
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


def get_upgrade_command() -> str:
    if is_binary_install():
        return f"install from source, see https://github.com/{FORK_REPO}#quick-install"
    root = checkout_root()
    if root is not None:
        return f'git -C "{root}" pull --ff-only'
    commands = {
        "pipx": f"pipx install --force git+{FORK_GIT_URL}",
        "uv": f"uv tool install --force git+{FORK_GIT_URL}",
        "pip": f"pip install --upgrade git+{FORK_GIT_URL}",
    }
    return commands.get(get_install_method(), commands["pip"])


def _reinstall_command(root: Path) -> str:
    suffix = " --suffix=-dev" if Path(sys.argv[0]).stem.endswith("-dev") else ""
    return f'pipx install --editable "{root}"{suffix} --force'


def notify_update(console: Console) -> None:
    latest = get_available_update()
    if not latest:
        return
    console.print(
        f"[#eab308]A new version of this strix fork is available:[/] "
        f"[dim]fork {FORK_VERSION}[/] [dim]→[/] [bold #22c55e]fork {latest}[/]"
        f"  [dim]·[/]  [#60a5fa]{escape(get_upgrade_command())}[/]",
        soft_wrap=True,
    )
    console.print()


def _digest(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _local_fork_version(root: Path) -> str | None:
    """The FORK_VERSION in the checkout's files, as they are after a pull."""
    try:
        text = (root / "strix" / "fork_version.py").read_text(encoding="utf-8")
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

    before = _digest(root / "pyproject.toml")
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
    if _digest(root / "pyproject.toml") != before:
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
    console.print("[#22c55e]✓ strix fork updated — restart strix to use the new version[/]")
    return True


def _apply_update(console: Console, latest: str) -> bool:
    root = checkout_root()
    if root is not None and not is_binary_install():
        return run_checkout_update(console, root, latest)
    console.print(
        f"[#eab308]Update this strix fork with:[/] [#60a5fa]{escape(get_upgrade_command())}[/]",
        soft_wrap=True,
    )
    return False


def prompt_update_if_available(console: Console) -> bool:
    """Offer an update before a scan starts. True if strix was updated."""
    latest = get_available_update()
    if not latest or not sys.stdin.isatty() or not sys.stdout.isatty():
        return False
    console.print()
    console.print(
        f"[#eab308]A new version of this strix fork is available:[/] "
        f"[dim]fork {FORK_VERSION}[/] [dim]→[/] [bold #22c55e]fork {latest}[/]"
    )
    console.print(
        "[dim]  y — update now    n — not now (ask again next run)    s — skip this version[/]"
    )
    choice = Prompt.ask("Update strix?", choices=["y", "n", "s"], default="n")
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
    if not _is_newer(latest, FORK_VERSION):
        console.print(f"[#22c55e]strix fork {FORK_VERSION} is already the latest version.[/]")
        return True
    console.print(
        f"[#eab308]Updating this strix fork:[/] [dim]fork {FORK_VERSION}[/] [dim]→[/] "
        f"[bold #22c55e]fork {latest}[/]"
    )
    return _apply_update(console, latest)
