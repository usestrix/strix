"""The Qt side of the window. Everything it shows comes from ``strix.app.view``."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import (
    Property,
    QByteArray,
    QObject,
    QRectF,
    QSize,
    Qt,
    QTimer,
    QUrl,
    Signal,
    Slot,
)
from PySide6.QtGui import QFont, QFontDatabase, QGuiApplication, QIcon, QImage, QPainter, QPixmap
from PySide6.QtNetwork import QNetworkProxy
from PySide6.QtQml import QQmlApplicationEngine
from PySide6.QtQuick import QQuickImageProvider
from PySide6.QtSvg import QSvgRenderer

from strix.app.icons import svg
from strix.app.link import Link
from strix.app.view import snapshot, time_left
from strix.app.wording import TEXTS


if TYPE_CHECKING:
    from collections.abc import Coroutine

QML = Path(__file__).resolve().parent / "qml"
ICON = Path(__file__).with_name("icon.svg")
# The process that runs the scan is gone, or it closes the window itself.
EXIT_LEFT_ALONE = 3
# So that a click meant for the last card never answers the one that takes its place.
DECIDE_DELAY = 0.7
_REDRAW_EVERY = 0.03


class _Icons(QQuickImageProvider):
    """``image://icons/<name>/<colour without #>``"""

    def __init__(self) -> None:
        super().__init__(QQuickImageProvider.ImageType.Image)

    def requestImage(self, address: str, _size: QSize, wanted: QSize) -> QImage:  # noqa: N802
        name, _, colour = address.partition("/")
        image = QImage(wanted if wanted.isValid() else QSize(48, 48), QImage.Format.Format_ARGB32)
        image.fill(Qt.GlobalColor.transparent)
        painter = QPainter(image)
        QSvgRenderer(QByteArray(svg(name, f"#{colour}").encode())).render(
            painter, QRectF(image.rect())
        )
        painter.end()
        return image


# "own": the window draws its title bar itself. WSL has none to offer, and the one that Qt
# draws instead does not fit in.
FRAME = "AMBEROWL_WINDOW_FRAME"


class Bridge(QObject):
    """What QML may see and do."""

    viewChanged = Signal()  # noqa: N815
    cardChanged = Signal()  # noqa: N815
    queueChanged = Signal()  # noqa: N815
    setupChanged = Signal()  # noqa: N815
    # Number of the request, what went wrong, and the result as JSON.
    answered = Signal(int, str, str)
    tick = Signal()
    _arrived = Signal(object)
    _failed = Signal(str, str)
    _no_browser = Signal()
    _broken = Signal()
    browserMissingChanged = Signal()  # noqa: N815

    def __init__(self, port: int, token: str) -> None:
        super().__init__()
        self._address = f"http://127.0.0.1:{port}/#token={token}"
        self._loop = asyncio.new_event_loop()
        self._link = Link(port, token, self._on_change)
        self._redraw_planned = False
        self._view: dict[str, Any] = snapshot(self._link)["view"]
        self._setup: dict[str, Any] = {}
        self._requests = 0
        self._cards: list[dict[str, Any]] = []
        self._deadlines: dict[str, Any] = {}
        self._chosen = ""
        self._card: dict[str, Any] = {}
        self._card_problem = ("", "")
        self._seen = ""
        self._hold_until = 0.0
        self._arrived.connect(self._show)
        self._failed.connect(self._show_problem)
        self._browser_missing = False
        self._no_browser.connect(self._show_no_browser)
        self._broken.connect(self.left_alone)
        self._clock = QTimer(self)
        self._clock.setInterval(1000)
        self._clock.timeout.connect(self.tick)
        self._clock.start()

    def connect_to_scan(self) -> None:
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._link.run())
            # Refused for good. Stay for what is still on screen.
            self._loop.run_forever()
        finally:
            # A window that no longer hears of the scan must not look alive.
            self._broken.emit()

    def _on_change(self) -> None:
        """On the thread of the connection. A burst of messages makes one update."""
        if not self._redraw_planned:
            self._redraw_planned = True
            self._loop.call_later(_REDRAW_EVERY, self._publish)

    def _publish(self) -> None:
        self._redraw_planned = False
        self._arrived.emit(snapshot(self._link))

    @Slot(object)
    def _show(self, arrived: dict[str, Any]) -> None:
        self._deadlines = arrived["deadlines"]
        # Once the scan runs there is none, and the start page goes with what it had.
        if arrived["setup"] and arrived["setup"] != self._setup:
            self._setup = arrived["setup"]
            self.setupChanged.emit()
        if arrived["view"] != self._view:
            self._view = arrived["view"]
            self.viewChanged.emit()
        self._show_cards(arrived["cards"])

    def _show_cards(self, cards: list[dict[str, Any]]) -> None:
        queue_before = self._queue()
        self._cards = cards
        current = next((card for card in cards if card["id"] == self._chosen), None)
        current = current or (cards[0] if cards else {})
        if current != self._card:
            if current.get("key") != self._card.get("key"):
                self._hold_until = time.monotonic() + DECIDE_DELAY
                QTimer.singleShot(int(DECIDE_DELAY * 1000) + 20, self.tick.emit)
            self._card = current
            self.cardChanged.emit()
            self.tick.emit()
        if self._queue() != queue_before:
            self.queueChanged.emit()

    def _queue(self) -> list[dict[str, Any]]:
        return [card for card in self._cards if card["id"] != self._card.get("id")]

    @Slot(str, str)
    def _show_problem(self, approval_id: str, problem: str) -> None:
        self._card_problem = (approval_id, problem)
        self.cardChanged.emit()

    @Property("QVariantMap", constant=True)
    def texts(self) -> dict[str, str]:
        return dict(TEXTS["card"])

    @Property("QVariantMap", constant=True)
    def startTexts(self) -> dict[str, Any]:  # noqa: N802
        return {name: TEXTS[name] for name in ("start", "providers", "depths")}

    @Property("QVariantMap", notify=setupChanged)
    def setup(self) -> dict[str, Any]:
        return self._setup

    @Slot(str, str, result=int)
    def request(self, command: str, payload: str) -> int:
        """Send a command. ``answered`` brings the answer, with the number returned here."""
        if not command.startswith(("setup.", "folder.")):
            raise ValueError("Not a command of the start page")
        self._requests += 1
        number = self._requests

        async def run() -> None:
            try:
                result = await self._link.send(command, json.loads(payload))
            except Exception as exc:  # noqa: BLE001 - the operator has to see any reason
                self.answered.emit(number, str(exc) or "Something went wrong", "null")
            else:
                self.answered.emit(number, "", json.dumps(result))

        asyncio.run_coroutine_threadsafe(run(), self._loop)
        return number

    @Property("QVariantMap", notify=viewChanged)
    def view(self) -> dict[str, Any]:
        return self._view

    @Property("QVariantMap", notify=cardChanged)
    def card(self) -> dict[str, Any]:
        return self._card

    @Property("QVariantList", notify=queueChanged)
    def queue(self) -> list[dict[str, Any]]:
        return self._queue()

    @Property(str, notify=cardChanged)
    def cardProblem(self) -> str:  # noqa: N802
        approval_id, problem = self._card_problem
        return problem if approval_id == self._card.get("id") else ""

    @Property(str, notify=cardChanged)
    def lostAnswer(self) -> str:  # noqa: N802
        """A problem of an answer whose card is no longer there to show it."""
        approval_id, problem = self._card_problem
        if not problem or approval_id == self._card.get("id"):
            return ""
        return f"Your last answer may not have counted: {problem}"

    @Property(bool, notify=tick)
    def mayDecide(self) -> bool:  # noqa: N802
        return time.monotonic() >= self._hold_until

    @Property(str, notify=tick)
    def timeLeft(self) -> str:  # noqa: N802
        deadline = self._deadlines.get(self._card.get("id", ""))
        return time_left(*deadline) if deadline else ""

    @Slot(str)
    def choose(self, approval_id: str) -> None:
        self._chosen = approval_id
        self._show_cards(self._cards)
        self.tick.emit()

    @Slot(str)
    def seen(self, key: str) -> None:
        """The operator has had the whole action on screen."""
        self._seen = key

    @Slot(bool, str)
    def decide(self, approved: bool, note: str) -> None:
        card = self._card
        if not card or card["answered"] or not self.mayDecide:
            return
        if approved and (card["truncated"] or self._seen != card["key"]):
            return
        approval_id = card["id"]
        self._card_problem = ("", "")
        self._command(approval_id, self._link.decide(approval_id, approved=approved, note=note))

    def _command(self, approval_id: str, command: Coroutine[Any, Any, None]) -> None:
        async def run() -> None:
            try:
                await command
            except Exception as exc:  # noqa: BLE001 - the operator has to see any reason
                self._failed.emit(approval_id, str(exc))

        asyncio.run_coroutine_threadsafe(run(), self._loop)

    @Slot()
    def openInBrowser(self) -> None:  # noqa: N802
        # A text-mode browser blocks until it is closed.
        threading.Thread(target=self._open_page, daemon=True).start()

    def _open_page(self) -> None:
        try:
            opened = webbrowser.open(self._address)
        except (OSError, webbrowser.Error):
            opened = False
        if not opened:
            self._no_browser.emit()

    @Slot()
    def _show_no_browser(self) -> None:
        self._browser_missing = True
        self.browserMissingChanged.emit()

    @Property(bool, notify=browserMissingChanged)
    def browserMissing(self) -> bool:  # noqa: N802
        return self._browser_missing

    @Slot()
    def quit(self) -> None:
        QGuiApplication.exit(0)

    @Slot()
    def left_alone(self) -> None:
        QGuiApplication.exit(EXIT_LEFT_ALONE)


class _Pipe(QObject):
    """Says when the process that runs the scan lets go of its end."""

    closed = Signal()

    def watch(self) -> None:
        def wait() -> None:
            while os.read(0, 1024):
                pass
            self.closed.emit()

        threading.Thread(target=wait, daemon=True).start()


def _icon() -> QIcon:
    """Drawn for every size a dock or task bar asks for, so that it is sharp in each."""
    icon = QIcon()
    drawing = QSvgRenderer(str(ICON))
    for size in (16, 20, 24, 32, 40, 48, 64, 128, 256):
        image = QImage(size, size, QImage.Format.Format_ARGB32)
        image.fill(Qt.GlobalColor.transparent)
        painter = QPainter(image)
        drawing.render(painter, QRectF(image.rect()))
        painter.end()
        icon.addPixmap(QPixmap.fromImage(image))
    return icon


def _be_an_app_of_its_own() -> None:
    """Otherwise the Windows task bar counts the window to Python and shows Python's icon."""
    if sys.platform == "win32":
        import ctypes  # noqa: PLC0415

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("amberowl")


def _application() -> QGuiApplication:
    _be_an_app_of_its_own()
    QGuiApplication.setApplicationName("amberowl")
    QGuiApplication.setDesktopFileName("amberowl")
    # The window shows plain text only, so a target cannot make it load anything. Should one
    # find a way, nothing leaves this computer: this proxy cannot exist. The connection to
    # the scan does not use Qt.
    QNetworkProxy.setApplicationProxy(
        QNetworkProxy(QNetworkProxy.ProxyType.Socks5Proxy, "127.0.0.1", 0)
    )
    application = QGuiApplication(sys.argv[:1])
    application.setWindowIcon(_icon())
    font = QFont(application.font())
    font.setPixelSize(15)
    application.setFont(font)
    return application


def _engine(bridge: Bridge) -> QQmlApplicationEngine:
    engine = QQmlApplicationEngine()
    engine.addImageProvider("icons", _Icons())
    mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont).family()
    own_frame = os.environ.get(FRAME) == "own"
    engine.setInitialProperties({"app": bridge, "mono": mono, "ownFrame": own_frame})
    engine.load(QUrl.fromLocalFile(str(QML / "Main.qml")))
    return engine


def _say_ready() -> None:
    os.write(1, b"ready\n")
    # From here on, a message could quote the target, and the terminal must not show it.
    nothing = os.open(os.devnull, os.O_WRONLY)
    os.dup2(nothing, 2)
    # A browser started from here would keep the pipe open after the window is gone.
    os.dup2(nothing, 1)


def check() -> int:
    """Whether Qt finds its libraries and the window loads. Without them, Qt aborts."""
    application = _application()
    bridge = Bridge(0, "")
    engine = _engine(bridge)
    ok = bool(engine.rootObjects())
    # In this order: the window still reads from the bridge while it goes.
    del engine, bridge, application
    return 0 if ok else 1


def show(port: int, token: str) -> int:
    application = _application()
    bridge = Bridge(port, token)
    engine = _engine(bridge)
    if not engine.rootObjects():
        return 1
    window: Any = engine.rootObjects()[0]
    window.frameSwapped.connect(_say_ready, Qt.ConnectionType.SingleShotConnection)
    window.show()
    pipe = _Pipe()
    pipe.closed.connect(bridge.left_alone)
    pipe.watch()
    bridge.connect_to_scan()
    return int(application.exec())
