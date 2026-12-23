"""The start page of the native window. The scan process is played by ``_Scan``."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

import pytest


pytest.importorskip("PySide6", reason="the app extra is not installed")

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAccessible, QGuiApplication, QKeySequence
from PySide6.QtTest import QTest

from strix.interface.web import setup as web_setup
from tests.test_app_parity import LAUNCH_FIELDS_NOT_YET_IN_APP, _fields
from tests.test_app_window import _Desk, application  # noqa: F401


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


CONNECTION = {
    "model": "openai/some-model",
    "api_base": "",
    "aws_profile": "",
    "aws_region": "",
}
DEFAULTS: dict[str, Any] = {
    **CONNECTION,
    "chatgpt_signed_in": False,
    "aws_profiles": [
        {"name": "home", "region": "eu-west-1", "sso": False},
        {"name": "work", "region": "eu-central-1", "sso": True},
    ],
    "targets": ["https://shop.example"],
    "brief": "",
    "long_brief": 0,
    "scan_mode": "standard",
    "max_budget_usd": 25,
    "hard_scope": False,
    "scope_allow": [],
    "scope_passage": [],
    "given_profiles": [],
    "options": {},
}
IDLE: dict[str, Any] = {
    "phase": "idle",
    "error": "",
    "failed_step": "",
    "verified": None,
    "test": None,
    "offered": None,
    "sign_in": None,
    "signed_in": "",
    "signed_out": "",
    "has_key": False,
    "chatgpt_signed_in": None,
}
FOLDER = "/home/me/scans\u200bx"
KEY = "typed-by-hand-1"


class _Scan:
    """Answers at once, except for the commands in ``held``."""

    def __init__(self, desk: _Desk, monkeypatch: pytest.MonkeyPatch) -> None:
        self.desk = desk
        self.sent: list[tuple[str, dict[str, Any]]] = []
        self.answers: dict[str, Any] = {"setup.defaults": DEFAULTS}
        self.refuse: dict[str, str] = {}
        self.held: set[str] = set()
        self.open: list[Callable[[], None]] = []
        self.missing: list[str] = []
        self.setup = dict(IDLE)

        def run(coroutine: Any, _loop: Any) -> None:
            with pytest.raises(StopIteration):
                coroutine.send(None)

        async def send(command: str, payload: dict[str, Any]) -> Any:
            self.sent.append((command, payload))
            if command in self.refuse:
                raise RuntimeError(self.refuse[command])
            if command == "setup.check":
                return self.check()
            return self.answers.get(command, {})

        monkeypatch.setattr(desk.bridge._link, "send", send)
        monkeypatch.setattr("strix.app.window.asyncio.run_coroutine_threadsafe", self._plan(run))

    def _plan(self, run: Any) -> Any:
        # Later, as from the other thread: never before request() has returned.
        def plan(coroutine: Any, loop: Any) -> None:
            command = coroutine.cr_frame.f_locals.get("command", "")

            def answer() -> None:
                run(coroutine, loop)

            if command in self.held:
                self.open.append(answer)
            else:
                QTimer.singleShot(0, answer)

        return plan

    def check(self) -> dict[str, Any]:
        return {
            "tested": self.setup["verified"] is not None,
            "budget_ok": True,
            "rate_ok": True,
            "accounts": [],
            "secrets": [],
            "missing": list(self.missing),
        }

    def show(self, **setup: Any) -> None:
        self.setup = {**self.setup, **setup}
        self.desk.show(scan_state="setup", setup=self.setup, working_dir=FOLDER)
        self.settle()

    def settle(self) -> None:
        """Until nothing was sent for a while. Counts rounds too: a slow computer draws long."""
        sent, rounds, since = len(self.sent), 0, time.monotonic()
        while rounds < 10 or time.monotonic() - since < 0.2:
            QTest.qWait(15)
            rounds += 1
            if len(self.sent) != sent:
                sent, rounds, since = len(self.sent), 0, time.monotonic()

    def payloads(self, command: str) -> list[dict[str, Any]]:
        return [payload for name, payload in self.sent if name == command]

    def item(self, name: str) -> Any:
        return self.desk.child(name)

    def text(self, name: str) -> str:
        return str(self.item(name).property("text"))

    def type(self, name: str, text: str, *, replace: bool = True) -> None:
        item = self.item(name)
        item.forceActiveFocus()
        if replace:
            item.setProperty("text", "")
        for char in text:
            QTest.keyClick(self.desk.window, char)
        self.settle()

    def agree(self) -> None:
        """Say yes to the question that is open."""
        QTest.qWait(300)
        waiting = [self.desk.window.contentItem()]
        while waiting:
            item = waiting.pop()
            if item.objectName() == "agree" and item.isVisible():
                item.forceActiveFocus()
                QTest.keyClick(self.desk.window, Qt.Key.Key_Space)
                self.settle()
                return
            waiting.extend(item.childItems())
        raise AssertionError("no question is open")

    def press(self, name: str) -> None:
        item = self.item(name)
        item.forceActiveFocus()
        QTest.qWait(20)
        assert item.property("enabled"), name
        QTest.keyClick(self.desk.window, Qt.Key.Key_Space)
        self.settle()


@pytest.fixture
def scan(application: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Scan]:  # noqa: F811
    del application
    opened = _Desk(monkeypatch)
    scan = _Scan(opened, monkeypatch)
    scan.show()
    yield scan
    opened.close()


def test_it_starts_with_what_the_command_line_gave(scan: _Scan) -> None:
    assert scan.text("model") == "some-model"
    assert scan.item("model").property("prefix") == "openai/"
    assert scan.item("provider-OpenAI").property("chosen")
    assert scan.text("targets") == "https://shop.example"
    assert scan.text("budget") == "25"
    assert scan.item("depth-standard").property("chosen")
    assert len(scan.payloads("setup.defaults")) == 1


def test_a_start_sends_what_the_page_sends(scan: _Scan) -> None:
    scan.show(verified=CONNECTION)
    scan.type("scanName", "shop")
    scan.press("depth-deep")
    scan.press("hardScope")
    scan.type("allow", "api.example")
    scan.press("start")
    (sent,) = scan.payloads("setup.launch")
    assert sent == {
        "connection": CONNECTION,
        "folder": FOLDER,
        "name": "shop",
        "targets": ["https://shop.example"],
        "hard_scope": True,
        "scope_allow": ["api.example"],
        "scope_passage": [],
        "auth_profiles": [],
        "brief": None,
        "scan_mode": "deep",
        "max_budget_usd": 25,
    }
    assert set(sent) == web_setup.LAUNCH_FIELDS - LAUNCH_FIELDS_NOT_YET_IN_APP


def test_the_check_gets_every_field_but_no_key(scan: _Scan) -> None:
    scan.type("key", KEY)
    question = scan.payloads("setup.check")[-1]
    assert set(question) == _fields("StartQuestion")
    assert question["key_typed"] is True
    assert KEY not in json.dumps(scan.payloads("setup.check"))
    # Nor does a screen reader get it.
    interface = QAccessible.queryAccessibleInterface(scan.item("key"))
    assert KEY not in interface.text(QAccessible.Text.Value)


def test_nothing_starts_while_something_is_missing(scan: _Scan) -> None:
    scan.missing = ["test the model"]
    scan.type("budget", "30")
    assert scan.text("missing") == "Still to do: test the model."
    assert not scan.item("start").property("enabled")


def test_the_last_check_before_the_start_counts(scan: _Scan) -> None:
    scan.show(verified=CONNECTION)
    scan.missing = ["add a target"]
    scan.press("start")
    assert scan.payloads("setup.launch") == []


def test_an_answer_for_an_earlier_question_is_ignored(scan: _Scan) -> None:
    scan.show(verified=CONNECTION)
    scan.held = {"setup.check"}
    scan.type("budget", "1")
    scan.type("budget", "2", replace=False)
    early, late = scan.open[0], scan.open[-1]
    late()
    scan.missing = ["correct the budget"]
    early()
    QTest.qWait(50)
    assert scan.item("start").property("enabled")


def test_the_key_goes_once_its_test_has_passed(scan: _Scan) -> None:
    scan.type("key", KEY)
    scan.press("test")
    assert scan.payloads("setup.connect") == [{**CONNECTION, "api_key": KEY}]
    asked = {"model": CONNECTION["model"], "question": "Reply OK"}
    scan.show(phase="connecting", test=asked)
    assert scan.text("key") == KEY
    scan.show(phase="idle", test={**asked, "answer": "OK", "seconds": 1}, verified=CONNECTION)
    assert scan.text("key") == ""
    assert "OK" in scan.text("answer")


@pytest.mark.parametrize("change", ["failed", "typed on"])
def test_the_key_stays_when_it_was_not_the_one_that_passed(scan: _Scan, change: str) -> None:
    scan.type("key", KEY)
    scan.press("test")
    asked = {"model": CONNECTION["model"], "question": "Reply OK"}
    scan.show(phase="connecting", test=asked)
    if change == "failed":
        scan.show(phase="idle", error="Wrong key", failed_step="connecting")
        assert scan.text("modelProblem") == "Wrong key"
        assert scan.text("key") == KEY
    else:
        scan.type("key", "2", replace=False)
        scan.show(phase="idle", test={**asked, "answer": "OK"}, verified=CONNECTION)
        assert scan.text("key") == f"{KEY}2"


def test_a_refused_command_is_shown_and_the_key_stays(scan: _Scan) -> None:
    scan.refuse["setup.connect"] = "Another step is still running"
    scan.type("key", KEY)
    scan.press("test")
    assert scan.text("modelProblem") == "Another step is still running"
    assert scan.text("key") == KEY


def test_a_key_never_reaches_another_provider(scan: _Scan) -> None:
    scan.type("key", KEY)
    scan.press("provider-Anthropic")
    assert scan.text("key") == ""
    assert scan.item("model").property("prefix") == "anthropic/"
    scan.press("provider-other")
    scan.type("model", "mistral/x")
    scan.type("key", KEY)
    scan.type("model", "groq/x")
    scan.press("test")
    assert scan.payloads("setup.connect") == []
    assert scan.text("key") == ""
    assert "typed for mistral" in scan.text("modelProblem")


def test_a_key_for_a_model_without_provider_stays_with_it(scan: _Scan) -> None:
    scan.press("provider-other")
    scan.type("model", "gpt-5.2")
    scan.type("key", KEY)
    scan.type("model", "anthropic/x")
    scan.press("test")
    assert scan.payloads("setup.connect") == []
    assert scan.text("key") == ""


def test_the_region_of_a_profile_is_not_read_as_markup(scan: _Scan) -> None:
    profiles = [{"name": "work", "region": "<img src='x'>", "sso": True}]
    page = scan.item("startPage")
    page.setProperty("defaults", {**DEFAULTS, "aws_profiles": profiles})
    scan.type("awsProfile", "work")
    assert scan.item("awsRegion").property("placeholderText") == "eu-central-1"


def test_the_start_page_sends_only_its_own_commands(scan: _Scan) -> None:
    with pytest.raises(ValueError, match="Not a command"):
        scan.desk.bridge.request("approval.decide", "{}")


def test_forgetting_can_be_tried_again(scan: _Scan) -> None:
    scan.show(has_key=True, error="Not writable", failed_step="signing_out")
    scan.press("signOut")
    scan.agree()
    scan.show(phase="signing_out", error="", failed_step="")
    scan.show(phase="idle", signed_out="Forgotten", has_key=False)
    assert scan.text("model") == ""


def test_the_focus_does_not_stay_on_a_button_that_went(scan: _Scan) -> None:
    scan.show(phase="connecting", test={"model": CONNECTION["model"], "question": "Reply OK"})
    scan.press("cancelStep")
    scan.show(phase="idle")
    assert scan.item("test").property("activeFocus")


def test_a_list_near_the_edge_opens_inside_the_window(scan: _Scan) -> None:
    scan.desk.window.setWidth(640)
    scan.desk.window.setHeight(480)
    models = [{"id": f"bedrock/{n}", "name": f"M{n}", "tools": True} for n in range(20)]
    scan.press("provider-Bedrock")
    scan.type("model", "x")
    scan.show(offered={"aws_profile": "", "aws_region": "eu-central-1", "models": models})
    scan.press("offered")
    QTest.qWait(100)
    entries = scan.item("entries")
    bottom = entries.mapToScene(entries.boundingRect().bottomLeft()).y()
    assert entries.height() > 200
    assert bottom <= 480


def test_the_provider_in_front_of_the_model_cannot_be_edited(scan: _Scan) -> None:
    scan.press("provider-Bedrock")
    for _ in range(3):
        QTest.keyClick(scan.desk.window, Qt.Key.Key_Backspace)
    QGuiApplication.clipboard().setText("bedrock/eu.x")
    QTest.keySequence(scan.desk.window, QKeySequence(QKeySequence.StandardKey.Paste))
    assert scan.text("model") == "eu.x"
    scan.press("test")
    assert scan.payloads("setup.connect")[0]["model"] == "bedrock/eu.x"
    # Another provider after it is part of the name, as OpenRouter needs it.
    scan.press("provider-OpenRouter")
    scan.type("model", "anthropic/x")
    scan.press("test")
    assert scan.payloads("setup.connect")[1]["model"] == "openrouter/anthropic/x"


def test_a_name_can_start_like_its_provider(scan: _Scan) -> None:
    scan.press("provider-OpenRouter")
    scan.type("model", "openrouter/auto")
    assert scan.text("model") == "openrouter/auto"


def test_the_provider_of_a_whole_name_keeps_what_was_typed(scan: _Scan) -> None:
    scan.press("provider-other")
    scan.type("model", "openai/gpt")
    scan.type("key", KEY)
    scan.press("provider-OpenAI")
    assert scan.text("model") == "gpt"
    assert scan.text("key") == KEY
    scan.press("test")
    assert scan.payloads("setup.connect")[0] == {
        **CONNECTION,
        "model": "openai/gpt",
        "api_key": KEY,
    }


def test_bedrock_lists_and_signs_out_before_a_model_is_named(scan: _Scan) -> None:
    scan.press("provider-Bedrock")
    scan.press("listModels")
    assert scan.payloads("setup.list_models")[0]["model"] == "bedrock/"
    scan.type("awsProfile", "work")
    assert scan.text("signOut") == "Sign out of AWS"


def test_typing_goes_on_while_the_scan_sends_news(scan: _Scan) -> None:
    scan.type("targets", "https://a.example")
    field = scan.item("targets")
    field.setProperty("cursorPosition", 9)
    scan.show(phase="signing_in", sign_in={"url": "https://sign.example", "code": "AB-CD"})
    scan.show(phase="idle", sign_in=None, signed_in="aws")
    assert field.property("activeFocus")
    assert field.property("cursorPosition") == 9
    assert scan.text("targets") == "https://a.example"


def test_tab_leaves_a_text_area(scan: _Scan) -> None:
    scan.type("targets", "x")
    QTest.keyClick(scan.desk.window, Qt.Key.Key_Tab)
    assert not scan.item("targets").property("activeFocus")
    assert scan.text("targets") == "x"


def test_a_new_line_is_another_target(scan: _Scan) -> None:
    scan.show(verified=CONNECTION)
    scan.type("targets", "a.example")
    QTest.keyClick(scan.desk.window, Qt.Key.Key_Return)
    scan.type("targets", "b.example", replace=False)
    scan.press("start")
    assert scan.payloads("setup.launch")[0]["targets"] == ["a.example", "b.example"]


def test_sign_in_and_out_of_aws(scan: _Scan) -> None:
    scan.press("provider-Bedrock")
    scan.type("model", "x")
    scan.type("awsProfile", "work")
    scan.press("signIn")
    scan.press("useCode")
    codes = [payload["device_code"] for payload in scan.payloads("setup.sign_in")]
    assert codes == [False, True]
    assert scan.payloads("setup.sign_in")[0]["aws_profile"] == "work"
    scan.press("signOut")
    assert scan.payloads("setup.sign_out") == []
    scan.agree()
    assert scan.payloads("setup.sign_out") == [{"service": "aws", "aws_profile": "work"}]


def test_forgetting_the_model_empties_the_fields(scan: _Scan) -> None:
    scan.show(has_key=True)
    scan.press("signOut")
    scan.agree()
    scan.show(phase="signing_out")
    assert scan.text("model") == "some-model"
    scan.show(phase="idle", signed_out="Forgotten", has_key=False)
    assert scan.text("model") == ""


def test_a_model_of_the_list_is_taken(scan: _Scan) -> None:
    scan.press("provider-Bedrock")
    scan.type("model", "x")
    scan.press("listModels")
    assert len(scan.payloads("setup.list_models")) == 1
    models = [
        {"id": "bedrock/a", "name": "A", "tools": True},
        {"id": "bedrock/b", "name": "B", "tools": False},
    ]
    scan.show(offered={"aws_profile": "", "aws_region": "eu-central-1", "models": models})
    scan.press("offered")
    QTest.keyClick(scan.desk.window, Qt.Key.Key_Down)
    QTest.keyClick(scan.desk.window, Qt.Key.Key_Return)
    QTest.qWait(100)
    assert scan.text("model") == "b"


def test_the_folder_is_chosen_from_a_list(scan: _Scan) -> None:
    places = {
        "folder": "/home/me",
        "parent": "/home",
        "folders": [{"name": "other", "path": "/home/me/other"}],
        "total": 1,
        "scans": 2,
    }
    scan.answers["folder.list"] = places
    scan.press("changeFolder")
    QTest.qWait(300)
    assert scan.payloads("folder.list") == [{"path": FOLDER}]
    assert scan.text("folderPath") == "/home/me"
    scan.refuse["folder.open"] = "Not allowed"
    scan.press("useFolder")
    assert scan.payloads("folder.open") == [{"path": "/home/me", "new_folder": ""}]
    del scan.refuse["folder.open"]
    scan.type("newFolder", "new")
    QTest.keyClick(scan.desk.window, Qt.Key.Key_Return)
    QTest.qWait(300)
    assert scan.payloads("folder.open")[-1] == {"path": "/home/me", "new_folder": "new"}


@pytest.mark.parametrize("size", [(640, 480), (900, 480), (1180, 760), (1900, 1000)])
def test_the_start_button_stays_in_view(scan: _Scan, size: tuple[int, int]) -> None:
    window = scan.desk.window
    window.setWidth(size[0])
    window.setHeight(size[1])
    QTest.qWait(100)
    start = scan.item("start")
    # In a narrow window it is below the steps, and the keyboard brings it into view.
    for name in ("model", "targets") if size[0] >= 900 else ("budget",):
        scan.item(name).forceActiveFocus()
        QTest.qWait(50)
        if size[0] < 900:
            start.forceActiveFocus()
            QTest.qWait(50)
        bottom = start.mapToScene(start.boundingRect().bottomRight())
        assert 0 < bottom.x() <= size[0]
        assert 100 < bottom.y() <= size[1]


def test_a_field_out_of_view_is_scrolled_to(scan: _Scan) -> None:
    window = scan.desk.window
    window.setWidth(640)
    window.setHeight(480)
    QTest.qWait(100)
    for name in ("budget", "model"):
        field = scan.item(name)
        field.forceActiveFocus()
        QTest.qWait(50)
        top = field.mapToScene(field.boundingRect().topLeft()).y()
        assert 60 < top < 480 - field.height()


def test_the_page_comes_after_a_connection_that_failed(
    application: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    del application
    opened = _Desk(monkeypatch)
    scan = _Scan(opened, monkeypatch)
    scan.refuse["setup.defaults"] = "The connection to the scan was lost"
    scan.show()
    with pytest.raises(AssertionError):
        scan.item("model")
    del scan.refuse["setup.defaults"]
    opened.link.connection = "retrying"
    scan.show()
    opened.link.connection = "open"
    scan.show()
    assert scan.text("model") == "some-model"
    opened.close()


def test_the_page_goes_when_the_scan_runs(scan: _Scan) -> None:
    scan.show(phase="launching")
    assert scan.text("start") == "Preparing the scan…"
    scan.desk.show(setup=None)
    with pytest.raises(AssertionError):
        scan.item("startPage")
