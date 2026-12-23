"""What the native window shows and sends, tested without Qt against the real server."""

from __future__ import annotations

import asyncio
import json
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

import strix.app
from strix.app import link as link_module
from strix.app import view, wording
from strix.app.link import CommandError, Link, read_start
from strix.interface.tui.backend import protocol
from strix.interface.web import server as web_server
from tests.test_web_gui import _eventually, _guard, _show_pending, gui  # noqa: F401 - fixture


if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from tests.test_web_gui import _Gui

APP = Path(strix.app.__file__).parent
WEB = Path(web_server.__file__).parents[1] / "viewer" / "frontend" / "gui"


class _Window:
    def __init__(self, gui: _Gui, token: str) -> None:  # noqa: F811
        self.changes = 0
        self.link = Link(int(gui.base.rsplit(":", 1)[1]), token, self._changed)
        self.task = asyncio.create_task(self.link.run())

    def _changed(self) -> None:
        self.changes += 1

    @property
    def shown(self) -> dict[str, Any]:
        return view.snapshot(self.link)


@pytest.fixture
async def window(gui: _Gui) -> AsyncIterator[_Window]:  # noqa: F811
    window = _Window(gui, gui.token)
    await _eventually(lambda: window.link.state is not None)
    yield window
    window.task.cancel()


# --- the connection ----------------------------------------------------------------


async def test_it_shows_the_scan(gui: _Gui, window: _Window) -> None:  # noqa: F811
    shown = window.shown["view"]
    assert shown["status"] == "Scan running"
    assert (shown["mood"], shown["over"], shown["connected"]) == ("watching", False, True)
    assert {"name": "Target", "value": "https://example.com"} in shown["facts"]
    assert gui.token not in json.dumps(shown)


async def test_a_wrong_token_is_final(gui: _Gui) -> None:  # noqa: F811
    window = _Window(gui, "wrong")
    await asyncio.wait_for(window.task, 5)
    assert window.link.connection == "refused"
    assert "does not accept" in window.shown["view"]["errors"][0]


async def test_it_comes_back_after_the_connection_was_lost(window: _Window) -> None:
    socket = window.link._socket
    assert socket is not None
    await socket.close()
    await _eventually(lambda: window.link.connection == "retrying")
    assert window.shown["view"]["status"].startswith("Connection lost")
    await _eventually(lambda: window.link.connection == "open")


async def test_the_next_scan_starts_empty(gui: _Gui, window: _Window) -> None:  # noqa: F811
    window.link.items["vulnerabilities"]["old"] = {"id": "old", "severity": "high"}
    gui.runtime.close_run()
    await _eventually(lambda: window.link.connection == "closing")
    assert window.link.state is None
    assert window.shown["view"]["counts"]["findings"] == 0
    following = await asyncio.wait_for(gui.task, 5)
    assert following is not None
    following.listener.close()


async def test_a_lost_connection_ends_open_questions(window: _Window) -> None:
    waiting = asyncio.get_running_loop().create_future()
    window.link._answers["9"] = waiting
    socket = window.link._socket
    assert socket is not None
    await socket.close()
    with pytest.raises(CommandError, match="lost"):
        await asyncio.wait_for(waiting, 5)


def test_the_codes_and_version_are_those_of_the_server() -> None:
    for name in ("CLOSE_UNAUTHORIZED", "CLOSE_NEXT_SCAN", "CLOSE_TOO_MANY_TABS"):
        assert getattr(link_module, name) == getattr(web_server, name)
    assert link_module.PROTOCOL_VERSION == protocol.PROTOCOL_VERSION
    assert link_module.MAX_FRAME_BYTES > protocol.MAX_COLLECTION_FRAME_BYTES


@pytest.mark.parametrize("line", ["", "[]", "no json", "5"])
def test_the_window_does_not_open_by_itself(line: str) -> None:
    with pytest.raises(ValueError, match="amberowl app"):
        read_start(line)


def test_the_window_does_not_load_the_scan_engine() -> None:
    # It would take seconds until the window opens.
    code = "import sys, strix.app.link, strix.app.view; print('strix.interface' in sys.modules)"
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert done.stdout.strip() == "False"


@pytest.mark.parametrize(
    ("code", "connection"),
    [(1001, "ended"), (4401, "refused"), (4410, "closing"), (4429, "retrying"), (None, "retrying")],
)
def test_what_the_end_of_a_connection_means(code: int | None, connection: str) -> None:
    link = Link(1, "t", lambda: None)
    link.connection = "open"
    link._disconnected(code)
    assert link.connection == connection


# --- approvals ---------------------------------------------------------------------


async def test_a_card_is_answered_once(
    gui: _Gui,  # noqa: F811
    window: _Window,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    decisions = _show_pending(monkeypatch, _guard(gui), category="deletes_data")
    gui.runtime.controller.notify_changed()
    await _eventually(lambda: bool(window.shown["cards"]))
    card = window.shown["cards"][0]
    assert (card["title"], card["allow"]) == ("wants to delete data", "Allow this deletion")
    assert window.shown["view"]["status"] == "1 waiting for you"
    assert window.shown["view"]["mood"] == "alert"

    await asyncio.gather(*(window.link.decide("a1", approved=True) for _ in range(3)))
    assert decisions == [True]


async def test_a_shortened_action_can_only_be_blocked(
    gui: _Gui,  # noqa: F811
    window: _Window,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard = _guard(gui)
    decisions = _show_pending(monkeypatch, guard, summary="x" * 5_000_000)
    notes: list[str] = []
    resolve = guard.resolve

    def record(*arguments: Any, note: str = "", **options: Any) -> bool:
        notes.append(note)
        return resolve(*arguments, note=note, **options)

    monkeypatch.setattr(guard, "resolve", record)
    gui.runtime.controller.notify_changed()
    await _eventually(lambda: bool(window.shown["cards"]))
    assert window.shown["cards"][0]["truncated"]
    with pytest.raises(CommandError, match="not shown in full"):
        await window.link.decide("a1", approved=True)
    assert decisions == []
    await window.link.decide("a1", approved=False, note="Too long")
    assert (decisions, notes) == ([False], ["Too long"])


async def test_a_refused_answer_can_be_given_again(
    gui: _Gui,  # noqa: F811
    window: _Window,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _show_pending(monkeypatch, _guard(gui))
    gui.runtime.controller.notify_changed()
    await _eventually(lambda: bool(window.shown["cards"]))

    async def refuse(*_: Any) -> None:
        raise CommandError("Not now")

    monkeypatch.setattr(window.link, "send", refuse)
    with pytest.raises(CommandError, match="Not now"):
        await window.link.decide("a1", approved=False)
    assert not window.shown["cards"][0]["answered"]


async def test_an_answer_for_a_card_that_left_is_not_lost_silently(window: _Window) -> None:
    with pytest.raises(CommandError, match="expired"):
        await window.link.decide("gone", approved=True)
    assert window.link._answers == {}


def test_names_and_reasons_cannot_pretend_to_be_the_window() -> None:
    assert view.plain("Agent\u202eevil\nAllowed\u200b", 60) == "Agent evil Allowed "
    assert view.plain("a\u2028Allowed\u061c", 60) == "a Allowed "
    assert view.plain("x" * 70, 60) == "x" * 60 + "…"


@pytest.mark.parametrize(
    ("seconds", "on_timeout", "expected"),
    [
        (65, "block", "Blocked without an answer in 1:05"),
        (5, "allow", "Runs without an answer in 0:05"),
        (-5, "block", "Blocked without an answer in 0:00"),
        (90000, "block", ""),
    ],
)
def test_the_time_left(seconds: int, on_timeout: str, expected: str) -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    approval = {"expires_at": (now + timedelta(seconds=seconds)).isoformat()}
    assert view.time_left(approval, on_timeout, now) == expected
    assert view.time_left({}, on_timeout, now) == ""


# --- the same as the web page ------------------------------------------------------


def _javascript(text: str) -> str:
    return re.sub(r"//.*", "", text)


def test_the_wording_is_that_of_the_web_page() -> None:
    source = _javascript((WEB / "suggestions.ts").read_text())
    known = {**wording._BY_CATEGORY, "OTHER": wording._OTHER}
    for category, expected in known.items():
        start = source.index("const OTHER" if category == "OTHER" else f"  {category}: {{")
        body = source[start : source.index("\n};" if category == "OTHER" else "\n  },", start)]
        title, allow = (re.search(rf'{key}: "(.*?)"', body) for key in ("title", "allow"))
        assert title is not None
        assert allow is not None
        assert (title[1], allow[1]) == (expected.title, expected.allow)
        presets = re.findall(r'label: "(.*?)",\s*note: "(.*?)"', body)
        assert presets == [tuple(preset) for preset in expected.presets]
    categories = re.findall(r"^  (\w+): \{$", source, flags=re.M)
    assert set(categories) == set(wording._BY_CATEGORY)
    explain = re.search(r'EXPLAIN: Preset = \{\s*label: "(.*?)",\s*note: "(.*?)"', source)
    assert explain is not None
    assert explain.groups() == tuple(wording._EXPLAIN)


def test_the_status_texts_are_those_of_the_web_page() -> None:
    page = (WEB / "App.tsx").read_text()
    for text in view._CONNECTION.values():
        assert text in page, text


def test_the_card_waits_as_long_as_on_the_web_page() -> None:
    page = (WEB / "store.ts").read_text()
    window = (APP / "window.py").read_text()
    delay = re.search(r"^DECIDE_DELAY = ([\d.]+)$", window, flags=re.M)
    assert delay is not None
    assert f"DECIDE_DELAY = {float(delay[1]) * 1000:.0f};" in page


def test_the_card_speaks_like_the_web_page() -> None:
    page = (WEB / "Approvals.tsx").read_text()
    card = (APP / "qml" / "ApprovalCard.qml").read_text()
    for text in (
        "Risk check: ",
        "This action is too long to show in full, so it can only be blocked here.",
        "Block and suggest:",
        "Own note…",
        "What should the agent do instead?",
        "Block with note",
    ):
        assert text in page, text
        assert text in card, text


def test_the_colours_are_those_of_the_web_page() -> None:
    root = re.search(r":root \{(.*?)\}", (WEB / "gui.css").read_text(), flags=re.S)
    assert root is not None
    web = dict(re.findall(r"--(\w+): (#[0-9a-f]{6})", root[1]))
    theme = (APP / "qml" / "Theme.qml").read_text()
    app = dict(re.findall(r'property color (\w+): "(#[0-9a-f]{6})"', theme))
    assert app == {name: web[name] for name in app}
    assert len(app) == 12


# --- what QML may do ---------------------------------------------------------------


def _qml() -> dict[str, str]:
    files = {path.name: _javascript(path.read_text()) for path in (APP / "qml").glob("*.qml")}
    assert len(files) > 6
    return files


def test_no_text_of_the_target_is_read_as_markup() -> None:
    for name, source in _qml().items():
        if name != "PlainText.qml":
            assert not re.search(r"\b(Text|Label|TextEdit|TextArea|TextInput) \{", source), name
    assert "textFormat: Text.PlainText" in _qml()["PlainText.qml"]


def test_qml_cannot_open_or_load_anything() -> None:
    for name, source in _qml().items():
        assert not re.search(
            r"https?:|openUrl|XMLHttpRequest|Loader|createQmlObject|WebEngine|eval\(", source
        ), name
        for address in re.findall(r"source: .*?\"(.*?)\"", source):
            assert address == "image://icons/", name
