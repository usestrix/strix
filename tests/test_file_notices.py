"""Changed files of upstream Strix carry a notice, and it changes nothing else."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest
from jinja2 import Environment

from strix.skills import _parse_skill_content


ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("file_notices", ROOT / "scripts/file_notices.py")
assert _spec is not None
assert _spec.loader is not None
file_notices = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(file_notices)


def _marked(name: str, text: str) -> str:
    comment = file_notices.style(Path(name))
    assert comment is not None
    result: str = file_notices.with_notice(text, comment)
    assert file_notices.NOTICE in result
    return result


@pytest.mark.parametrize(
    ("name", "first"),
    [
        ("run.sh", "#!/bin/bash\n"),
        ("app.spec", "# -*- mode: python ; coding: utf-8 -*-\n"),
        ("Dockerfile", "# syntax=docker/dockerfile:1\n"),
        ("index.html", "<!doctype html>\n"),
        ("page.mdx", "---\n"),
    ],
)
def test_lines_that_must_come_first_stay_first(name: str, first: str) -> None:
    assert _marked(name, first + "rest\n").startswith(first)


def test_a_prompt_renders_as_before() -> None:
    prompt = "You are {{ name }}.\n\nRules\n"
    rendered = Environment(autoescape=True).from_string(_marked("a.jinja", prompt)).render(name="x")
    assert rendered == Environment(autoescape=True).from_string(prompt).render(name="x")


def test_agents_do_not_see_the_notice_of_a_skill() -> None:
    skill = "---\nname: idor\ndescription: x\n---\n\n# IDOR\n"
    marked = _marked("idor.md", skill)
    assert _parse_skill_content(marked) == _parse_skill_content(skill)


def test_the_built_pages_have_the_notice() -> None:
    interface = ROOT / "strix" / "interface"
    built = [
        *(interface / "viewer" / "static" / "assets").iterdir(),
        *(interface / "web" / "static").glob("app.*"),
    ]
    assert len(built) == 4
    for path in built:
        assert path.read_text(encoding="utf-8").startswith(f"/* {file_notices.NOTICE} */"), path


def test_the_go_notice_is_not_the_package_documentation() -> None:
    assert "\n\npackage app\n" in _marked("a.go", "package app\n")


def test_every_changed_file_has_the_notice() -> None:
    known = subprocess.run(
        ["git", "merge-base", "upstream/main", "HEAD"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    if known.returncode:
        pytest.skip("needs the history of upstream: git fetch upstream main")
    missing = [path.relative_to(ROOT).as_posix() for path in file_notices.unmarked()]
    assert missing == [], "run scripts/file_notices.py"
    by_hand = [path.relative_to(ROOT).as_posix() for path in file_notices.unnamed()]
    assert by_hand == [], "name them in NOTICE"
