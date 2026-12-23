#!/usr/bin/env python3
"""Put a notice into every file of upstream Strix that amberowl changed.

The Apache License asks for one in modified files (section 4b). Run it before a
pull request; ``--check`` only lists the files without one. It needs the
upstream history: ``git fetch upstream main``.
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
_STYLES = {
    ".go": _SLASHES + "\n",  # with the empty line it is not the package documentation
    ".ts": _SLASHES,
    ".tsx": _SLASHES,
    ".css": "/* {} */\n",
    ".jinja": "{{# {} -#}}\n",  # the dash keeps the line break out of the prompt
    **dict.fromkeys((".py", ".sh", ".yml", ".yaml", ".toml", ".spec"), _HASH),
}
_NAMES = {"Makefile": _HASH, ".gitignore": _HASH, "Dockerfile": _HASH}
_FIRST = re.compile(r"(?:#!.*\n)?(?:# -\*-.*\n|# syntax=.*\n)?")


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
    """None for files without comments, documents, skills and served pages (see NOTICE)."""
    return _NAMES.get(path.name) or _STYLES.get(path.suffix)


def with_notice(text: str, comment: str) -> str:
    match = _FIRST.match(text)
    end = match.end() if match else 0
    return text[:end] + comment.format(NOTICE) + text[end:]


def unmarked() -> list[Path]:
    base = _git("merge-base", "upstream/main", "HEAD").strip()
    names = _git("diff", "--name-only", "--diff-filter=MR", "-z", base).split("\0")
    paths = [ROOT / name for name in names if name]
    return [
        path for path in paths if style(path) and NOTICE not in path.read_text(encoding="utf-8")
    ]


def main(argv: list[str]) -> int:
    try:
        missing = unmarked()
    except subprocess.CalledProcessError as exc:
        sys.exit(f"{exc.stderr.strip()}\nThe upstream history is missing: git fetch upstream main")
    for path in missing:
        print(path.relative_to(ROOT).as_posix())  # noqa: T201
        if "--check" not in argv:
            text = path.read_text(encoding="utf-8")
            path.write_text(with_notice(text, style(path) or _HASH), encoding="utf-8", newline="\n")
    return 1 if missing and "--check" in argv else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
