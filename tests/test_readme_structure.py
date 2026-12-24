"""The README is amberowl's own and says where the program comes from.

Apache 2.0 asks a modified version to say that it was modified; the README does
that in a notice at the top and NOTICE does it too. The README of Strix, with its
offers and community links, is not repeated.
"""

import re
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _readme() -> str:
    return (ROOT / "README.md").read_text(encoding="utf-8")


def test_readme_has_its_parts_in_order() -> None:
    readme = _readme()
    headings = (
        "## Authorized use only",
        "## Highlights",
        "## What this fork changes",
        "## Quick install",
        "## First steps",
        "## Fork features in detail",
        "## Based on Strix",
        "## License and Modifications",
    )
    positions = [readme.find(f"\n{heading}\n") for heading in headings]
    assert -1 not in positions, dict(zip(headings, positions, strict=True))
    assert positions == sorted(positions)


def test_the_readme_does_not_advertise_strix_services() -> None:
    services = r"(?:app|docs)\.strix\.ai|strix\.ai/demo|discord\.gg|x\.com/strix"
    assert re.findall(services, _readme()) == []


def test_the_readme_keeps_the_thanks_of_strix() -> None:
    assert "Strix builds on the incredible work of open-source projects like" in _readme()


def test_readme_states_the_modification_and_license() -> None:
    readme = _readme()
    # The notice comes before any section, so nobody misses it.
    assert "This is a modified version of" in readme.split("\n## ")[0]
    assert "https://github.com/usestrix/strix" in readme
    assert "[Apache License 2.0](LICENSE)" in readme
    assert "](NOTICE)" in readme


def test_notice_names_the_original_and_its_copyright() -> None:
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    copyright_line = re.search(r"Copyright \d{4} [^\n]+", license_text)
    assert copyright_line is not None
    assert copyright_line.group(0).strip() in notice
    assert "modified version of Strix" in notice


def test_every_place_names_both_copyright_holders() -> None:
    page = "strix/interface/viewer/frontend/gui/Setup.tsx"
    for place in ("NOTICE", "README.md", page):
        text = (ROOT / place).read_text(encoding="utf-8")
        assert re.search(r"(Copyright|©) 2026 Jakob Kretz", text), place
        assert re.search(r"(Copyright|©) 2025 OmniSecure Inc\.", text), place


def test_readme_links_resolve() -> None:
    readme = _readme()
    targets = re.findall(r'(?:\]\(|src="|srcset=")([^)"#\s]+)', readme)
    local = [t for t in targets if not re.match(r"^[a-z][a-z0-9+.-]*:", t)]
    missing = [t for t in local if not (ROOT / t).exists()]
    assert missing == []


def test_update_handling_is_documented() -> None:
    readme = _readme()
    assert "amberowl --update" in readme
    assert "STRIX_NO_UPDATE_CHECK" in readme
    config = (ROOT / "docs" / "advanced" / "configuration.mdx").read_text(encoding="utf-8")
    assert "STRIX_NO_UPDATE_CHECK" in config


def test_amberowl_and_strix_start_the_same_program() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["scripts"]["amberowl"] == project["scripts"]["strix"]
