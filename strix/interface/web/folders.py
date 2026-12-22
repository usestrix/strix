"""Choose the folder that scans are read from and stored in, before a scan starts."""

from __future__ import annotations

import os
import sys
from itertools import islice
from pathlib import Path
from typing import Any

from strix.core.paths import (
    OLD_RUNS_DIR_NAME,
    RUNS_DIR_NAME,
    runs_base_dir,
    stored_run_dirs,
)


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


def list_folders(path: str) -> dict[str, Any]:
    """The folders inside ``path``, without hidden ones and those that hold the scans."""
    folder = _existing(path or "~")
    try:
        with os.scandir(folder) as entries:
            names = [entry.name for entry in islice(entries, _MAX_ENTRIES) if _is_shown(entry)]
        scans = len(stored_run_dirs(runs_base_dir(cwd=folder)))
    except OSError as error:
        raise ValueError(f"{folder} cannot be read: {error.strerror}") from error
    names.sort(key=str.casefold)
    return {
        "folder": str(folder),
        "parent": "" if folder.parent == folder else str(folder.parent),
        "folders": [{"name": name, "path": str(folder / name)} for name in names[:MAX_FOLDERS]],
        "total": len(names),
        "scans": scans,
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


__all__ = ["list_folders", "usable_folder", "work_in"]
