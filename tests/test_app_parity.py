"""The page and the native window: same texts, same commands, nothing forgotten on one side.

A new feature of the page that the window does not have yet must be written into
NOT_YET_IN_APP, so that it is a decision and not an oversight.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import strix.app
from strix.app.wording import TEXTS, wording_for
from strix.interface.web import client, setup
from strix.interface.web import server as web_server


APP = Path(strix.app.__file__).parent
WEB = Path(web_server.__file__).parents[1] / "viewer" / "frontend" / "gui"

NOT_YET_IN_APP = {
    "agent.send_message",
    "agent.stop",
    "report.export",
    "review.save",
    "run.close",
    "runs.list",
    "setup.retest_scan",
    "setup.stored_scan",
    "signin.cancel",
    "signin.resume",
    "signin.start",
}
# The end of its process already says so, also when the connection is gone.
NOT_NEEDED_IN_APP = {"app.quit"}
LAUNCH_FIELDS_NOT_YET_IN_APP = {
    "cvss_version",
    "diff_base",
    "files",
    "rate_limit",
    "report_language",
    "retest",
    "retest_digest",
    "scope_mode",
    "secrets",
    "skills",
}
COLLECTIONS_NOT_YET_IN_APP = {"events", "leads", "retest", "reviews"}


def _page() -> dict[str, str]:
    files = {path.name: path.read_text() for path in WEB.glob("*.ts*")}
    assert len(files) > 15
    return files


def _window() -> dict[str, str]:
    files = [*APP.glob("*.py"), *(APP / "qml").glob("*.qml")]
    assert len(files) > 12
    return {path.name: path.read_text() for path in files}


def _commands(source: str) -> set[str]:
    return set(re.findall(r'\bsend\(\s*"([a-z_.]+)"', source))


def _fields(interface: str) -> set[str]:
    """The fields of an interface in store.ts, with those it inherits."""
    source = _page()["store.ts"]
    found = re.search(rf"export interface {interface}( extends (\w+))? \{{(.*?)\n\}}", source, re.S)
    assert found is not None, interface
    own = set(re.findall(r"^  (\w+)\??:", found[3], re.M))
    return own | (_fields(found[2]) if found[2] else set())


def _sentences(value: Any) -> set[str]:
    if isinstance(value, dict):
        return set().union(*(_sentences(entry) for entry in value.values()))
    if isinstance(value, list):
        return set().union(*(_sentences(entry) for entry in value))
    return {value}


def test_the_page_uses_every_command() -> None:
    assert _commands("\n".join(_page().values())) == client.COMMANDS


def test_the_window_uses_every_command_or_says_so() -> None:
    used = _commands("\n".join(_window().values()))
    assert used <= client.COMMANDS
    assert used & NOT_YET_IN_APP == set(), "remove it from NOT_YET_IN_APP"
    assert used | NOT_YET_IN_APP | NOT_NEEDED_IN_APP == client.COMMANDS


def test_both_know_every_collection() -> None:
    page = _page()["store.ts"]
    # The page keeps findings as the rest of its list.
    named = {name for name in client.COLLECTIONS if f'=== "{name}"' in page}
    assert named == set(client.COLLECTIONS) - {"vulnerabilities"}
    held = re.search(r"^_COLLECTIONS = \((.*?)\)", _window()["link.py"], re.M)
    assert held is not None
    in_window = set(re.findall(r'"(\w+)"', held[1]))
    assert in_window & COLLECTIONS_NOT_YET_IN_APP == set()
    assert in_window | COLLECTIONS_NOT_YET_IN_APP == set(client.COLLECTIONS)


def test_the_page_sends_every_field_of_a_start() -> None:
    assert _fields("Launch") == setup.LAUNCH_FIELDS
    assert _fields("Continued") == setup.CONTINUE_FIELDS


def test_shared_texts_are_written_only_once() -> None:
    # Short ones, like "Block" or "deep", are also ordinary words of the code.
    shared = {text for text in _sentences(TEXTS) if len(text) > 15}
    assert len(shared) > 40
    for name, source in {**_page(), **_window()}.items():
        for text in shared:
            assert text not in source, (name, text)


def test_the_built_page_has_the_shared_texts() -> None:
    built = (Path(web_server.__file__).parent / "static" / "app.js").read_text()
    for text in _sentences(TEXTS):
        assert text in built, text


def test_every_text_of_the_card_is_shown_in_both() -> None:
    qml = "\n".join(text for name, text in _window().items() if name.endswith(".qml"))
    python = _window()["view.py"]
    for name in TEXTS["card"]:
        assert re.search(rf"texts\.card\.{name}\b", _page()["Approvals.tsx"]), name
        assert re.search(rf"app\.texts\.{name}\b", qml) or f'TEXTS["card"]["{name}"]' in python, (
            name
        )


def test_every_text_of_the_start_page_is_shown_in_both() -> None:
    page = "\n".join(_page().values())
    qml = "\n".join(text for name, text in _window().items() if name.endswith(".qml"))
    for name in TEXTS["start"]:
        assert re.search(rf"texts\.start\.{name}\b", page), name
        assert re.search(rf"\btexts\.{name}\b", qml), name


def test_every_card_ends_with_the_question_for_the_reason() -> None:
    for category in ("deletes_data", "changes_target", "disrupts_service", "other", None, "new"):
        wording = wording_for(category)
        assert wording["title"]
        assert wording["allow"].startswith("Allow")
        assert wording["presets"][-1] == TEXTS["explain"]
        assert len(wording["presets"]) >= 2
    assert wording_for("new") == wording_for(None) == wording_for("other")
