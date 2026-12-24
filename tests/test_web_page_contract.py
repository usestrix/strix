"""The page and the server name the same commands, collections and fields."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from strix.core.checks import levels, nuclei
from strix.interface.web import client, setup
from strix.interface.web import server as web_server


WEB = Path(web_server.__file__).parents[1] / "viewer" / "frontend" / "gui"
TEXTS: dict[str, Any] = json.loads((WEB / "texts.json").read_text(encoding="utf-8"))


def _page() -> dict[str, str]:
    files = {path.name: path.read_text(encoding="utf-8") for path in WEB.glob("*.ts*")}
    assert len(files) > 15
    return files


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
    page = "\n".join(_page().values())
    assert set(re.findall(r'\bsend\(\s*"([a-z_.]+)"', page)) == client.COMMANDS


def test_the_page_knows_every_collection() -> None:
    page = _page()["store.ts"]
    # The page keeps findings as the rest of its list.
    named = {name for name in client.COLLECTIONS if f'=== "{name}"' in page}
    assert named == set(client.COLLECTIONS) - {"vulnerabilities"}


def test_the_page_sends_every_field_of_a_start() -> None:
    assert _fields("Launch") == setup.LAUNCH_FIELDS
    assert _fields("Continued") == setup.CONTINUE_FIELDS


def test_the_tiles_offer_every_level() -> None:
    offered = {
        entry["name"]: tuple(value["name"] for value in entry["values"])
        for entry in TEXTS["levels"]
    }
    assert offered == levels.CHOICES
    [templates] = [entry["values"] for entry in TEXTS["levels"] if entry["name"] == "nuclei"]
    for value in templates:
        assert value["label"] == f"{len(nuclei.templates_for(value['name']))} templates"


def test_the_texts_are_written_only_once() -> None:
    # Short ones, like "Block" or "deep", are also ordinary words of the code.
    texts = {text for text in _sentences(TEXTS) if len(text) > 15}
    assert len(texts) > 40
    for name, source in _page().items():
        for text in texts:
            assert text not in source, (name, text)


def test_the_built_page_has_its_texts() -> None:
    built = (Path(web_server.__file__).parent / "static" / "app.js").read_text(encoding="utf-8")
    for text in _sentences(TEXTS):
        assert text in built, text


def test_every_text_of_the_card_and_the_start_page_is_used() -> None:
    page = "\n".join(_page().values())
    for section in ("card", "start"):
        for name in TEXTS[section]:
            assert re.search(rf"texts\.{section}\.{name}\b", page), (section, name)


def test_every_approval_can_be_allowed_or_blocked_with_a_note() -> None:
    assert set(TEXTS["approvals"]) == {
        "deletes_data",
        "changes_target",
        "disrupts_service",
        "other",
    }
    for wording in TEXTS["approvals"].values():
        assert wording["title"]
        assert wording["allow"].startswith("Allow")
        assert wording["presets"]
