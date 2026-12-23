"""Choose the folder of the scans before a scan starts, or a Word template for a report."""

from __future__ import annotations

import contextlib
import json
import os
import sys
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.core.paths import (
    OLD_RUNS_DIR_NAME,
    RUNS_DIR_NAME,
    runs_base_dir,
    stored_run_dirs,
)


if TYPE_CHECKING:
    from collections.abc import Callable

MAX_FOLDERS = 1000
_MAX_ENTRIES = 20_000


def _existing(path: str) -> Path:
    try:
        folder = Path(path).expanduser()
        if not folder.is_absolute():
            raise ValueError("Enter the whole path of the folder, or start it with ~")
        folder = folder.resolve()
        if not folder.is_dir():
            raise ValueError(f"There is no folder {folder}")
    except (OSError, RuntimeError) as error:  # RuntimeError: no home folder
        raise ValueError(f"{path} cannot be opened") from error
    return folder


def _is_shown(entry: os.DirEntry[str]) -> bool:
    if entry.name.startswith(".") or entry.name in {RUNS_DIR_NAME, OLD_RUNS_DIR_NAME}:
        return False
    try:
        return entry.name.isprintable() and entry.is_dir()
    except OSError:  # a link that leads to itself, for example
        return False


def _is_template(entry: os.DirEntry[str]) -> bool:
    # Word keeps a file that starts with ~$ beside each open document.
    if entry.name.startswith((".", "~$")) or not entry.name.lower().endswith(".docx"):
        return False
    try:
        return entry.name.isprintable() and entry.is_file()
    except OSError:
        return False


def _inside(folder: Path, shown: Callable[[os.DirEntry[str]], bool]) -> list[dict[str, str]]:
    try:
        with os.scandir(folder) as entries:
            names = [entry.name for entry in islice(entries, _MAX_ENTRIES) if shown(entry)]
    except OSError as error:
        raise ValueError(f"{folder} cannot be read: {error.strerror}") from error
    names.sort(key=str.casefold)
    return [{"name": name, "path": str(folder / name)} for name in names]


def _listing(folder: Path) -> dict[str, Any]:
    folders = _inside(folder, _is_shown)
    return {
        "folder": str(folder),
        "parent": "" if folder.parent == folder else str(folder.parent),
        "folders": folders[:MAX_FOLDERS],
        "total": len(folders),
    }


def list_folders(path: str) -> dict[str, Any]:
    """The folders inside ``path``, without hidden ones and those that hold the scans."""
    folder = _existing(path or "~")
    listing = _listing(folder)
    try:
        return {**listing, "scans": len(stored_run_dirs(runs_base_dir(cwd=folder)))}
    except OSError as error:
        raise ValueError(f"{folder} cannot be read: {error.strerror}") from error


def _last_template_path() -> Path:
    return Path.home() / ".strix" / "report-template.json"


def last_template() -> str:
    """The Word template of the latest report, or "" if there is none any more."""
    try:
        path = json.loads(_last_template_path().read_text(encoding="utf-8"))["template"]
        return path if isinstance(path, str) and Path(path).is_file() else ""
    except (OSError, ValueError, KeyError, TypeError):
        return ""


def remember_template(template: Path) -> None:
    # Only saves a click next time, so a report never fails over it.
    with contextlib.suppress(OSError):
        path = _last_template_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        # Not where a link leads: it may point to a newer template next time.
        path.write_text(json.dumps({"template": str(template.absolute())}), encoding="utf-8")


def list_templates(path: str) -> dict[str, Any]:
    """The folders and Word files inside ``path``; without one, where the last template is."""
    last = last_template()
    folder = _existing(path or (str(Path(last).parent) if last else "~"))
    return {
        **_listing(folder),
        "templates": _inside(folder, _is_template)[:MAX_FOLDERS],
        "last": last,
    }


def usable_folder(path: str, new: str) -> Path:
    """The folder to work in. ``new`` names one to create inside ``path``."""
    folder = _existing(path)
    if new:
        # One level, by name: never a path to somewhere else.
        if new in {".", ".."} or any(char in '/\\:*?"<>|' for char in new) or not new.isprintable():
            raise ValueError('The name of a folder must not contain these: / \\ : * ? " < > |')
        folder = folder / new
        try:
            folder.mkdir()
        except FileExistsError as error:
            raise ValueError(f"{new} already exists there. Open it instead") from error
        except OSError as error:
            raise ValueError(f"{new} cannot be created: {error.strerror}") from error
    if not os.access(folder, os.R_OK | os.W_OK | os.X_OK):
        raise ValueError(f"Scans cannot be stored in {folder}: writing there is not allowed")
    return folder


def work_in(folder: Path) -> None:
    """Like starting amberowl there. Only while no scan runs in this process."""
    try:
        os.chdir(folder)
    except OSError as error:
        raise ValueError(f"{folder} cannot be opened: {error.strerror}") from error
    if sys.platform == "win32":
        # Windows would otherwise look there first for git, docker and other programs.
        os.environ["NODEFAULTCURRENTDIRECTORYINEXEPATH"] = "1"


__all__ = [
    "last_template",
    "list_folders",
    "list_templates",
    "remember_template",
    "usable_folder",
    "work_in",
]
