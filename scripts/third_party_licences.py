#!/usr/bin/env python3
"""Write THIRD_PARTY_LICENSES.txt: the licences of the libraries built into amberowl.

The served pages contain npm libraries, the terminal interface contains Go modules. Their
licences ask to pass the text on with every copy. Python packages are not in here, pip
installs each with its own licence. owlpellet, the recording proxy, brings its own list.

Run it after a library was added: ``npm ci`` in strix/interface/viewer/frontend, then
``python3 scripts/third_party_licences.py``. tests/test_third_party_licences.py notices a
library that is missing.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "strix/interface/viewer/frontend"
GO_MODULES = (ROOT / "strix/interface/tui",)
TARGET = ROOT / "THIRD_PARTY_LICENSES.txt"
_TEXTS = re.compile(r"(un)?licen[cs]e|copying|copyright|notice|patents|.*-licen[cs]e", re.I)
# Has no such file, only these words in its README.
_STATED = {"go-localereader": "MIT, by Yasuhiro Matsumoto (a.k.a. mattn)"}
# Only needed for the build by their own account, but their styles end up in the pages.
_BUILT_IN = {"tailwindcss"}
_REQUIRED = re.compile(r"^\s*(?:require )?([\w.-]+\.[a-z]+/\S+) (v\S+)", re.M)


def npm_libraries() -> dict[str, Path]:
    """What a build of the pages can contain, by name, with its folder."""
    packages = json.loads((FRONTEND / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    return {
        name: FRONTEND / path
        for path, package in packages.items()
        if (name := path.rpartition("node_modules/")[2])
        and (name in _BUILT_IN or not (package.get("dev") or package.get("devOptional")))
    }


def go_libraries() -> list[tuple[str, str, Path]]:
    """The Go modules with name, version and the folder of the go.mod naming them.

    Two programs can contain different versions of one, whose texts can differ.
    """
    return [
        (name, version, module)
        for module in GO_MODULES
        for name, version in _REQUIRED.findall((module / "go.mod").read_text(encoding="utf-8"))
    ]


def _go_folder(name: str, version: str, module: Path) -> Path:
    result = subprocess.run(  # noqa: S603
        ["go", "mod", "download", "-json", f"{name}@{version}"],  # noqa: S607
        cwd=module,
        capture_output=True,
        text=True,
        check=True,
    )
    return Path(json.loads(result.stdout)["Dir"])


def _texts(folder: Path) -> str:
    files = sorted(p for p in folder.iterdir() if p.is_file() and _TEXTS.match(p.name))
    stated = _STATED.get(folder.name.partition("@")[0])
    if not files and stated:
        return stated
    if not files:
        raise SystemExit(f"no licence text in {folder}")
    texts = [path.read_text(encoding="utf-8", errors="replace") for path in files]
    return "\n\n".join("\n".join(map(str.rstrip, text.strip().splitlines())) for text in texts)


def main() -> None:
    folders = {*npm_libraries().items()}
    folders |= {(name, _go_folder(name, version, at)) for name, version, at in go_libraries()}
    # Many share one text word for word, which is then written once.
    names = defaultdict[str, dict[str, None]](dict)
    for name, folder in sorted(folders):
        names[_texts(folder)][name] = None
    parts = [
        "Licences of the libraries that are built into amberowl's pages and programs.\n"
        "Written by scripts/third_party_licences.py. amberowl itself: see LICENSE and NOTICE.\n"
    ]
    for text, users in names.items():
        listed = "\n".join(f"* {name}" for name in users)
        parts.append(f"{'=' * 80}\n{listed}\n{'-' * 80}\n{text}\n")
    TARGET.write_text("\n".join(parts), encoding="utf-8")


if __name__ == "__main__":
    main()
