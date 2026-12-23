"""The native window itself. Needs Qt, which only the ``app`` extra installs."""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import socket
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest


pytest.importorskip("PySide6", reason="the app extra is not installed")
os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["QT_QUICK_BACKEND"] = "software"

from PySide6.QtCore import QCoreApplication, QEvent, QObject, QPoint, Qt, QUrl
from PySide6.QtGui import QAccessible
from PySide6.QtNetwork import QNetworkProxy
from PySide6.QtQml import QQmlComponent
from PySide6.QtTest import QTest

from strix.app import window as window_module
from strix.app.link import CommandError, Link
from strix.app.view import snapshot
from strix.app.wording import wording_for
from strix.interface import app_window


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


ALLOW = (True, "")
STATE: dict[str, Any] = {
    "scan_state": "running",
    "run": "web-test",
    "model": "openai/some-model",
    "targets": ["https://shop.example"],
    "target_count": 3,
    "usage": {"cost": 1.5},
    "pending_approvals": [],
    "pending_approval_count": 0,
}


def _approval(name: str = "a1", **fields: Any) -> dict[str, Any]:
    return {
        "approval_id": name,
        "agent_name": "Order tester",
        "category": "deletes_data",
        "reason": "Deletes an order",
        "summary": "DELETE /orders/1 <img src='http://127.0.0.1:1/x.png'>",
        "truncated": False,
        **fields,
    }


class _Desk:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.bridge = window_module.Bridge(1, "token")
        self.link = Link(1, "token", lambda: None)
        self.link.connection = "open"
        self.exits: list[int] = []
        self.decisions: list[tuple[bool, str]] = []
        self.warnings: list[str] = []
        monkeypatch.setattr(window_module.QGuiApplication, "exit", self.exits.append)

        async def nothing() -> None:
            return

        def decide(_approval_id: str, *, approved: bool, note: str) -> Any:
            self.decisions.append((approved, note))
            return nothing()

        def run(_approval_id: str, command: Any) -> None:
            command.close()

        monkeypatch.setattr(self.bridge._link, "decide", decide)
        monkeypatch.setattr(self.bridge, "_command", run)
        self.engine = window_module._engine(self.bridge)
        self.engine.warnings.connect(
            lambda warnings: self.warnings.extend(warning.toString() for warning in warnings)
        )
        self.window: Any = self.engine.rootObjects()[0]
        self.window.show()

    def close(self) -> None:
        self.window.hide()
        del self.window
        self.engine.deleteLater()
        # Here and not by the garbage collector, which can run in the thread of a link: Qt
        # crashes when an object with a timer goes in another thread than its own.
        self.bridge.deleteLater()
        QTest.qWait(10)
        assert self.warnings == []

    def show(self, *approvals: dict[str, Any], **state: Any) -> None:
        self.link.state = {
            **STATE,
            "pending_approvals": list(approvals),
            "pending_approval_count": len(approvals),
            **state,
        }
        self.bridge._show(snapshot(self.link))
        if self.bridge._hold_until > time.monotonic():
            # Until wait_for_buttons, however slow this computer is.
            self.bridge._hold_until = time.monotonic() + 60
        QTest.qWait(50)

    def wait_for_buttons(self) -> None:
        self.bridge._hold_until = 0
        self.bridge.tick.emit()
        self.until(lambda: self.find("block").property("enabled"))
        QTest.qWait(50)

    def until(self, condition: Callable[[], object]) -> None:
        end = time.monotonic() + 5
        while not condition():
            assert time.monotonic() < end, "nothing happened"
            QTest.qWait(10)

    def child(self, name: str) -> Any:
        """Rows of a list are not children in the sense of findChild."""
        waiting = [self.window.contentItem()]
        while waiting:
            item = waiting.pop()
            if item.objectName() == name:
                return item
            waiting.extend(item.childItems())
        raise AssertionError(name)

    def find(self, name: str) -> Any:
        found = self.window.findChild(QObject, name)
        assert found is not None, name
        return found

    def click(self, name: str) -> None:
        item = self.window.findChild(QObject, name) or self.child(name)
        center = item.mapToScene(item.boundingRect().center())
        QTest.mouseClick(
            self.window, Qt.MouseButton.LeftButton, pos=QPoint(int(center.x()), int(center.y()))
        )
        QTest.qWait(20)


@pytest.fixture(scope="session")
def application() -> Any:
    # One for each process: the start page has its tests in another file.
    return QCoreApplication.instance() or window_module._application()


@pytest.fixture
def desk(application: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Desk]:
    del application
    desk = _Desk(monkeypatch)
    desk.show()
    yield desk
    desk.close()


def test_every_state_is_drawn_without_a_warning(desk: _Desk) -> None:
    desk.link.items["vulnerabilities"] = {
        str(place): {"id": str(place), "severity": severity}
        for place, severity in enumerate(("critical", "high", "medium", "low", "info", "info"))
    }
    desk.show()
    assert desk.find("status").property("text") == "Scan running"
    desk.show(_approval(), _approval("a2", category="unknown"), error="The provider is down")
    assert desk.window.title().startswith("Approval needed")
    desk.show(sign_in={"provider": "aws"})
    assert desk.window.title().startswith("Sign-in needed")
    desk.show(scan_state="setup", setup={"verified": None})
    desk.show(scan_state="completed")
    assert desk.bridge.view["mood"] == "asleep"
    desk.window.setWidth(640)
    QTest.qWait(50)


def test_a_click_is_only_taken_after_a_moment(desk: _Desk) -> None:
    desk.show(_approval())
    desk.click("allow")
    desk.bridge.decide(*ALLOW)
    assert desk.decisions == []
    desk.wait_for_buttons()
    desk.click("allow")
    assert desk.decisions == [ALLOW]


def test_a_click_meant_for_one_card_does_not_answer_the_next(desk: _Desk) -> None:
    desk.show(_approval())
    desk.wait_for_buttons()
    desk.show(_approval("a2"))
    desk.click("allow")
    desk.click("block")
    assert desk.decisions == []


@pytest.mark.parametrize("button", ["allow", "block"])
@pytest.mark.parametrize("key", [Qt.Key.Key_Return, Qt.Key.Key_Space, Qt.Key.Key_Enter])
def test_the_key_for_one_card_does_not_answer_the_next(
    desk: _Desk, button: str, key: Qt.Key
) -> None:
    desk.show(_approval())
    desk.wait_for_buttons()
    desk.find(button).forceActiveFocus(Qt.FocusReason.TabFocusReason)
    QTest.keyClick(desk.window, key)
    assert len(desk.decisions) == 1
    desk.show(_approval("a2"))
    desk.wait_for_buttons()
    QTest.keyClick(desk.window, key)
    QTest.qWait(20)
    assert len(desk.decisions) == 1


def test_every_suggestion_blocks_with_its_note(desk: _Desk) -> None:
    presets = wording_for("deletes_data")["presets"]
    desk.show(_approval())
    desk.wait_for_buttons()
    for place, preset in enumerate(presets):
        desk.click(f"preset{place}")
        assert desk.decisions.pop() == (False, preset["note"])
    desk.click("ownNote")
    desk.find("note").setProperty("text", "  Use order 7  ")
    QTest.qWait(20)
    desk.click("sendNote")
    assert desk.decisions == [(False, "Use order 7")]


def test_a_refused_answer_comes_back_to_its_card(
    desk: _Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def refuse(*_: Any, **__: Any) -> None:
        raise CommandError("Not now")

    monkeypatch.undo()
    monkeypatch.setattr(desk.bridge._link, "run", asyncio.Event().wait)
    monkeypatch.setattr(desk.bridge._link, "decide", refuse)
    desk.bridge.connect_to_scan()
    desk.show(_approval())
    desk.wait_for_buttons()
    desk.click("block")
    desk.until(lambda: desk.bridge.cardProblem == "Not now")
    desk.wait_for_buttons()


def test_a_request_behind_the_card_does_not_lock_it(desk: _Desk) -> None:
    desk.show(_approval())
    desk.wait_for_buttons()
    desk.show(_approval(), _approval("a2"))
    desk.click("block")
    assert desk.decisions == [(False, "")]


def test_a_new_card_does_not_take_the_focus_from_a_question(desk: _Desk) -> None:
    desk.click("quit")
    QTest.qWait(300)
    desk.show(_approval())
    desk.wait_for_buttons()
    QTest.keyClick(desk.window, Qt.Key.Key_Escape)
    desk.until(lambda: not desk.find("agree").property("visible"))
    # Except on macOS, this presses Quit again, which only asks once more.
    QTest.keyClick(desk.window, Qt.Key.Key_Return)
    QTest.qWait(50)
    assert desk.decisions == []
    assert desk.exits == []


def test_a_lost_answer_is_shown_after_its_card_is_gone(desk: _Desk) -> None:
    desk.show(_approval())
    desk.bridge._show_problem("a1", "It has expired")
    assert desk.bridge.cardProblem == "It has expired"
    assert desk.bridge.lostAnswer == ""
    desk.show()
    shown = desk.find("lostAnswer")
    assert shown.property("visible")
    assert "It has expired" in shown.property("text")
    desk.show(_approval("a2"))
    desk.wait_for_buttons()
    desk.click("block")
    assert desk.bridge.lostAnswer == ""


def test_a_screen_reader_gets_the_action(desk: _Desk) -> None:
    desk.show(_approval())

    def names(item: Any) -> Iterator[str]:
        yield item.text(QAccessible.Text.Name)
        for place in range(item.childCount()):
            yield from names(item.child(place))

    read = " ".join(names(QAccessible.queryAccessibleInterface(desk.window)))
    for part in ("Order tester", "wants to delete data", "DELETE /orders/1", "Deletes an order"):
        assert part in read


def test_no_key_answers_a_card_that_just_appeared(desk: _Desk) -> None:
    desk.show(_approval())
    desk.wait_for_buttons()
    for key in (Qt.Key.Key_Return, Qt.Key.Key_Space, Qt.Key.Key_Enter):
        QTest.keyClick(desk.window, key)
    QTest.qWait(20)
    assert desk.decisions == []


def test_a_long_action_has_to_be_read_to_the_end(desk: _Desk) -> None:
    desk.show(_approval(summary="GET /\n" * 200))
    desk.wait_for_buttons()
    desk.click("allow")
    desk.bridge.decide(*ALLOW)
    assert desk.decisions == []
    scroll = desk.find("action")
    scroll.setProperty("contentY", scroll.property("contentHeight") - scroll.property("height"))
    QTest.qWait(50)
    desk.click("allow")
    assert desk.decisions == [ALLOW]


def test_a_shortened_action_can_only_be_blocked(desk: _Desk) -> None:
    desk.show(_approval(truncated=True))
    desk.wait_for_buttons()
    assert not desk.find("allow").property("visible")
    desk.bridge.decide(*ALLOW)
    assert desk.decisions == []
    desk.click("block")
    assert desk.decisions == [(False, "")]


def test_another_card_can_be_answered_first(desk: _Desk) -> None:
    desk.show(_approval(), _approval("a2"))
    desk.bridge.choose("a2")
    assert desk.bridge.card["id"] == "a2"
    assert [card["id"] for card in desk.bridge.queue] == ["a1"]
    assert not desk.bridge.mayDecide


def test_closing_asks_first_while_a_scan_runs(desk: _Desk) -> None:
    desk.click("quit")
    QTest.qWait(300)
    assert desk.exits == []
    desk.click("agree")
    assert desk.exits == [0]


@pytest.mark.parametrize("answer", ["cancel", Qt.Key.Key_Escape, Qt.Key.Key_Return])
def test_the_question_is_not_answered_by_accident(desk: _Desk, answer: Any) -> None:
    desk.click("quit")
    QTest.qWait(300)
    if isinstance(answer, str):
        desk.click(answer)
    else:
        QTest.keyClick(desk.window, answer)
    QTest.qWait(300)
    assert desk.exits == []
    assert not desk.find("agree").property("visible")


def test_quitting_the_program_asks_too(desk: _Desk) -> None:
    # Cmd-Q on a Mac.
    quitting = QEvent(QEvent.Type.Quit)
    QCoreApplication.sendEvent(QCoreApplication.instance(), quitting)
    QTest.qWait(300)
    assert not quitting.isAccepted()
    assert desk.find("agree").property("visible")
    assert desk.window.isVisible()


def test_closing_after_the_scan_does_not_ask(desk: _Desk) -> None:
    desk.show(scan_state="completed")
    desk.window.close()
    assert desk.exits == [0]


def test_nothing_the_window_loads_leaves_the_computer(desk: _Desk) -> None:
    component = QQmlComponent(desk.engine)
    # An address for documentation, which nobody has.
    source = b'import QtQuick; Image { source: "http://192.0.2.1/a.png" }'
    component.setData(source, QUrl("file:///a.qml"))
    item = component.create()
    assert item is not None, component.errorString()
    # At once. Without the proxy, it would wait for an answer.
    desk.until(lambda: desk.warnings)
    item.deleteLater()
    assert QNetworkProxy.applicationProxy().port() == 0
    desk.warnings.clear()


def test_markup_of_a_target_loads_nothing(desk: _Desk) -> None:
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(0.2)
        image = f"<img src='http://127.0.0.1:{server.getsockname()[1]}/a.png'>"
        desk.show(_approval(summary=image, reason=image, agent_name=image), error=image)
        QTest.qWait(200)
        with pytest.raises(TimeoutError):
            server.accept()


def test_a_missing_browser_is_shown(desk: _Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []
    monkeypatch.setattr(window_module.webbrowser, "open", lambda url: bool(opened.append(url)))
    desk.bridge.openInBrowser()
    desk.until(lambda: desk.bridge.browserMissing)
    assert opened == ["http://127.0.0.1:1/#token=token"]


def test_an_answer_comes_back_from_the_other_thread(desk: _Desk) -> None:
    bridge = desk.bridge
    answers: list[tuple[int, str, str]] = []
    bridge.answered.connect(lambda *answer: answers.append(answer))
    thread = threading.Thread(target=bridge._loop.run_forever)
    thread.start()
    try:
        number = bridge.request("setup.check", "{}")
        desk.until(lambda: answers)
    finally:
        bridge._loop.call_soon_threadsafe(bridge._loop.stop)
        thread.join()
    assert answers == [(number, "Not connected to the scan", "null")]


def test_a_window_that_no_longer_hears_of_the_scan_ends(
    desk: _Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail() -> None:
        raise KeyError("a message nobody expected")

    monkeypatch.setattr(desk.bridge._link, "run", fail)
    monkeypatch.setattr("threading.excepthook", lambda _args: None)
    desk.bridge.connect_to_scan()
    desk.until(lambda: desk.exits)
    assert desk.exits == [window_module.EXIT_LEFT_ALONE]


# --- as a process ------------------------------------------------------------------

COMMAND = [sys.executable, "-P", "-m", "strix.app"]


@pytest.fixture
def _this_checkout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(filter(None, sys.path)))


@pytest.mark.usefixtures("_this_checkout")
def test_the_check_loads_the_window() -> None:
    done = subprocess.run([*COMMAND, "--check"], capture_output=True, text=True, check=False)  # noqa: S603
    assert done.returncode == 0, done.stderr


@pytest.mark.usefixtures("_this_checkout")
def test_the_window_says_when_it_is_there_and_goes_with_the_scan() -> None:
    with subprocess.Popen(  # noqa: S603
        COMMAND,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        assert process.stdin is not None
        assert process.stdout is not None
        process.stdin.write(json.dumps({"port": 1, "token": "t"}).encode() + b"\n")
        process.stdin.flush()
        assert process.stdout.readline() == b"ready\n"
        process.stdin.close()
        assert process.wait(10) == window_module.EXIT_LEFT_ALONE


@pytest.mark.usefixtures("_this_checkout")
def test_started_by_hand_it_says_what_to_do() -> None:
    done = subprocess.run(  # noqa: S603
        COMMAND, input="", capture_output=True, text=True, check=False
    )
    assert done.returncode == 2
    assert "amberowl app" in done.stderr


def test_the_system_draws_the_frame_unless_told_otherwise(desk: _Desk) -> None:
    assert not desk.window.flags() & Qt.WindowType.FramelessWindowHint
    assert not desk.find("titleBar").property("visible")
    assert not desk.child("edge1").isVisible()


@pytest.fixture
def framed(application: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Desk]:
    del application
    monkeypatch.setenv(window_module.FRAME, "own")
    desk = _Desk(monkeypatch)
    desk.show()
    yield desk
    desk.close()


def test_the_title_bar_of_the_window_works(framed: _Desk) -> None:
    window = framed.window
    # Written in both places, because the command does not load Qt.
    assert window_module.FRAME == app_window.FRAME
    assert window.flags() & Qt.WindowType.FramelessWindowHint
    framed.click("maximize")
    framed.until(lambda: window.visibility() == window.Visibility.Maximized)
    framed.click("maximize")
    framed.until(lambda: window.visibility() == window.Visibility.Windowed)
    framed.click("minimize")
    framed.until(lambda: window.visibility() == window.Visibility.Minimized)
    window.showNormal()
    framed.click("close")
    # A running scan is not stopped without a question.
    framed.until(lambda: framed.find("leave").property("visible"))
    assert framed.exits == []


def test_every_edge_of_the_window_can_be_pulled(framed: _Desk) -> None:
    window = framed.window
    width, height = window.width(), window.height()
    middle = {1: (width // 2, 2), 2: (2, height // 2), 4: (width - 4, height // 2)}
    middle |= {8: (width // 2, height - 2), 3: (2, 2), 5: (width - 2, 2)}
    middle |= {10: (2, height - 2), 12: (width - 2, height - 2)}
    for edge, (x, y) in middle.items():
        area = framed.child(f"edge{edge}")
        QTest.mousePress(window, Qt.MouseButton.LeftButton, pos=QPoint(x, y))
        assert area.property("pressed"), edge
        QTest.mouseRelease(window, Qt.MouseButton.LeftButton, pos=QPoint(x, y))


def test_the_icon_is_sharp_in_every_size(application: Any) -> None:
    for size in (16, 32, 48, 256):
        image = application.windowIcon().pixmap(size).toImage()
        assert image.width() >= size
        half = image.width() // 2
        assert image.pixelColor(0, 0).alpha() == 0
        assert image.pixelColor(half, image.width() // 10).name() == "#1f1b14"


def test_windows_does_not_count_the_window_to_python(monkeypatch: pytest.MonkeyPatch) -> None:
    named: list[str] = []
    shell = SimpleNamespace(SetCurrentProcessExplicitAppUserModelID=named.append)
    monkeypatch.setattr(ctypes, "windll", SimpleNamespace(shell32=shell), raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    window_module._be_an_app_of_its_own()
    assert named == ["amberowl"]
