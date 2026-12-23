"""The README keeps the fork part on top and the upstream README below it.

Apache 2.0 asks a modified version to say that it was modified; the fork's
README does that in a notice at the top and in NOTICE. Fork features belong in
the fork part, and the upstream README stays a verbatim block so upstream
syncs merge cleanly.
"""

import re
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
UPSTREAM_HEADING = "## Upstream Strix README"


def _readme() -> str:
    return (ROOT / "README.md").read_text(encoding="utf-8")


def test_readme_has_one_upstream_block_after_the_fork_part() -> None:
    readme = _readme()
    assert readme.count(UPSTREAM_HEADING) == 1
    fork_part, upstream_part = readme.split(UPSTREAM_HEADING)
    headings = (
        "## Highlights",
        "## What this fork changes",
        "## Quick install",
        "## First steps",
        "## Fork features in detail",
        "## License and Modifications",
    )
    positions = [fork_part.find(f"\n{heading}\n") for heading in headings]
    assert -1 not in positions, dict(zip(headings, positions, strict=True))
    assert positions == sorted(positions)
    # The upstream README follows with its own title.
    assert re.search(r"^# Strix$", upstream_part, re.MULTILINE)


def test_readme_states_the_modification_and_license() -> None:
    fork_part = _readme().split(UPSTREAM_HEADING)[0]
    # The notice comes before any section, so nobody misses it.
    assert "This is a modified version of" in fork_part.split("\n## ")[0]
    assert "https://github.com/usestrix/strix" in fork_part
    assert "[Apache License 2.0](LICENSE)" in fork_part
    assert "](NOTICE)" in fork_part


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


def test_fork_part_links_resolve() -> None:
    fork_part = _readme().split(UPSTREAM_HEADING)[0]
    targets = re.findall(r'(?:\]\(|src="|srcset=")([^)"#\s]+)', fork_part)
    local = [t for t in targets if not re.match(r"^[a-z][a-z0-9+.-]*:", t)]
    missing = [t for t in local if not (ROOT / t).exists()]
    assert missing == []


def test_update_handling_is_documented() -> None:
    fork_part = _readme().split(UPSTREAM_HEADING)[0]
    assert "amberowl --update" in fork_part
    assert "STRIX_NO_UPDATE_CHECK" in fork_part
    config = (ROOT / "docs" / "advanced" / "configuration.mdx").read_text(encoding="utf-8")
    assert "STRIX_NO_UPDATE_CHECK" in config


def test_amberowl_and_strix_start_the_same_program() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["scripts"]["amberowl"] == project["scripts"]["strix"]
