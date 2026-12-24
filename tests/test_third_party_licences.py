"""The licence texts of the libraries that are built into amberowl are passed on."""

from __future__ import annotations

import importlib.util
import re
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "third_party_licences", ROOT / "scripts" / "third_party_licences.py"
)
assert _SPEC is not None
assert _SPEC.loader is not None
licences = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(licences)


def test_every_built_in_library_is_listed_with_its_licence() -> None:
    text = licences.TARGET.read_text(encoding="utf-8")
    listed = set(re.findall(r"^\* (\S+)$", text, re.MULTILINE))
    built_in = {*licences.npm_libraries(), *(name for name, *_ in licences.go_libraries())}
    assert {"react", "highlight.js", "tailwindcss", "github.com/charmbracelet/lipgloss"} <= built_in
    assert built_in <= listed, "run scripts/third_party_licences.py"


def test_the_package_ships_the_licence_texts() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["license-files"] == ["LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt"]
