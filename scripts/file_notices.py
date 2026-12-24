#!/usr/bin/env python3
"""Put a notice into every file of upstream Strix that amberowl changed.

The Apache License asks for one in modified files (section 4b). Run it before a
pull request; ``--check`` only lists the files without one. Files that cannot
carry a comment, such as JSON and images, are named in NOTICE by hand. It needs
the upstream history: ``git fetch upstream main``.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
NOTICE = (
    "Modified for amberowl, © 2026 Jakob Kretz. "
    "Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)"
)
# How a comment looks, and what must stay above it.
_HASH = "# {}\n"
_SLASHES = "// {}\n"
_MARKUP = "<!-- {} -->\n"
_STYLES = {
    ".go": _SLASHES + "\n",  # with the empty line it is not the package documentation
    ".ts": _SLASHES,
    ".tsx": _SLASHES,
    ".js": _SLASHES,
    ".css": "/* {} */\n",
    ".html": _MARKUP,
    ".md": _MARKUP,
    ".mdx": "{{/* {} */}}\n",
    ".jinja": "{{# {} -#}}\n",  # the dash keeps the line break out of the prompt
    **dict.fromkeys((".py", ".sh", ".yml", ".yaml", ".toml", ".spec"), _HASH),
}
_NAMES = {"Makefile": _HASH, ".gitignore": _HASH, "Dockerfile": _HASH}
_FIRST = re.compile(r"(?:#!.*\n)?(?:# -\*-.*\n|# syntax=.*\n|<!doctype html>\n)?", re.IGNORECASE)
_FRONT_MATTER = "---\n"


def _git(*args: str) -> str:
    result = subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return result.stdout


def style(path: Path) -> str | None:
    """None for files that cannot carry a comment; NOTICE names those."""
    return _NAMES.get(path.name) or _STYLES.get(path.suffix)


def with_notice(text: str, comment: str) -> str:
    # The settings at the top of a document or skill are YAML, and agents never see them.
    if text.startswith(_FRONT_MATTER):
        return _FRONT_MATTER + _HASH.format(NOTICE) + text.removeprefix(_FRONT_MATTER)
    match = _FIRST.match(text)
    end = match.end() if match else 0
    return text[:end] + comment.format(NOTICE) + text[end:]


def _changed() -> list[Path]:
    base = _git("merge-base", "upstream/main", "HEAD").strip()
    # Renamed files count even when most of their text is new, hence the low limit.
    options = ("--name-only", "--diff-filter=MR", "--find-renames=30%", "-z")
    names = _git("diff", *options, base).split("\0")
    return [ROOT / name for name in names if name and name != "NOTICE"]


def unmarked() -> list[Path]:
    """Changed files that could carry the notice and do not."""
    return [
        path
        for path in _changed()
        if style(path) and NOTICE not in path.read_text(encoding="utf-8")
    ]


def unnamed() -> list[Path]:
    """Changed files that cannot carry the notice and are missing in NOTICE."""
    lines = (ROOT / "NOTICE").read_text(encoding="utf-8").splitlines()
    named = {line.removeprefix("- ").split(" (")[0] for line in lines if line.startswith("- ")}
    return [
        path
        for path in _changed()
        if not style(path) and path.relative_to(ROOT).as_posix() not in named
    ]


def main(argv: list[str]) -> int:
    check = "--check" in argv
    try:
        missing, by_hand = unmarked(), unnamed()
    except subprocess.CalledProcessError as exc:
        sys.exit(f"{exc.stderr.strip()}\nThe upstream history is missing: git fetch upstream main")
    for path in missing:
        print(path.relative_to(ROOT).as_posix())  # noqa: T201
        if not check:
            text = path.read_text(encoding="utf-8")
            path.write_text(with_notice(text, style(path) or _HASH), encoding="utf-8", newline="\n")
    for path in by_hand:
        print(f"{path.relative_to(ROOT).as_posix()}: name it in NOTICE")  # noqa: T201
    return 1 if by_hand or (missing and check) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
