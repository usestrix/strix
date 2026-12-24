"""The proxy of the upstream project is gone, with its query language and its libraries."""

from __future__ import annotations

import re
import subprocess

import pytest

from tests.proxy_sandbox import ROOT


_FORMER = re.compile(r"caido|httpql", re.IGNORECASE)
# Decisions keep their history, and the README says what was replaced and holds upstream's
# own text. The image is built from the upstream one, from which
# Dockerfile.fork removes the program and fork-check.sh makes sure that it did.
_ALLOWED = re.compile(
    r"docs/adr/.*|README\.md|CHANGELOG\.md|containers/Dockerfile\.fork|containers/fork-check\.sh"
    r"|tests/test_former_proxy\.py"
)


def test_nothing_mentions_the_former_proxy() -> None:
    listed = subprocess.run(
        ["git", "ls-files", "-z"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if listed.returncode != 0:
        pytest.skip("needs a git checkout")
    found = []
    for name in filter(None, listed.stdout.split("\0")):
        path = ROOT / name
        if _ALLOWED.fullmatch(name) or not path.is_file():
            continue
        text = path.read_bytes().decode("utf-8", "ignore")
        if _FORMER.search(name) or _FORMER.search(text):
            found.append(name)
    assert found == []
