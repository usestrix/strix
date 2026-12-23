"""The local web GUI: who may connect, what a tab may do, and how the scan outlives it."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import socket
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import aiohttp
import pytest

from strix.config.settings import DEFAULT_MAX_TURNS, ActionApprovalSettings
from strix.core.action_approvals import ActionApprovalGuard, _Approval
from strix.interface.tui import runtime as session_module
from strix.interface.web import client as web_client
from strix.interface.web import server as web_server
from strix.interface.web.cli import parse_gui_options
from strix.interface.web.runtime import WebRuntime
from strix.interface.web.server import bind_loopback


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable


_PAGE_SOURCE = Path(web_server.__file__).parents[1] / "viewer" / "frontend" / "gui"


def _args() -> argparse.Namespace:
    return argparse.Namespace(
        needs_setup=False,
        targets_info=[{"original": "https://example.com"}],
        instruction=None,
        scan_mode="deep",
        max_budget_usd=None,
        max_turns=DEFAULT_MAX_TURNS,
        scope_mode="auto",
        diff_base=None,
        local_sources=[],
        diff_scope={"active": False},
        user_explicit_instruction=None,
        run_name="web-test",
    )


class _Scan:
    """Stands in for the engine: runs until cancelled and counts how it ended."""

    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.cancelled = 0
        self.torn_down = False
        self.error: Exception | None = None

    async def __call__(self, **_kwargs: Any) -> None:
        self.started.set()
        if self.error is not None:
            raise self.error
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            self.cancelled += 1
            await asyncio.sleep(0.1)  # sandbox teardown; a second cancel would cut it short
            self.torn_down = True
            raise


class _Gui:
    def __init__(self, runtime: WebRuntime, scan: _Scan, http: aiohttp.ClientSession) -> None:
        self.runtime = runtime
        self.scan = scan
        self.http = http
        self.task = asyncio.create_task(runtime.run())

    @property
    def base(self) -> str:
        return self.runtime.web.url.partition("/#")[0]

    @property
    def token(self) -> str:
        return self.runtime.web.url.partition("#token=")[2]

    async def raw(self, **headers: str) -> aiohttp.ClientWebSocketResponse:
        return await self.http.ws_connect(
            f"{self.base}/ws", headers={"Origin": self.base, **headers}
        )

    async def tab(self, token: str | None = None) -> aiohttp.ClientWebSocketResponse:
        websocket = await self.raw()
        await websocket.send_json({"token": self.token if token is None else token})
        return websocket


async def _until(
    websocket: aiohttp.ClientWebSocketResponse, wanted: Callable[[dict[str, Any]], bool]
) -> dict[str, Any]:
    async with asyncio.timeout(5):
        while True:
            message: dict[str, Any] = json.loads(await websocket.receive_str())
            if wanted(message):
                return message


async def _command(
    websocket: aiohttp.ClientWebSocketResponse, name: str, payload: dict[str, Any]
) -> dict[str, Any]:
    request_id = f"{name}-{time.monotonic_ns()}"
    await websocket.send_json(
        {"version": 3, "type": name, "request_id": request_id, "payload": payload}
    )
    answer = await _until(websocket, lambda message: message.get("request_id") == request_id)
    result: dict[str, Any] = answer["payload"]
    return result


async def _close_code(websocket: aiohttp.ClientWebSocketResponse) -> int:
    async with asyncio.timeout(5):
        while True:
            message = await websocket.receive()
            if message.type is aiohttp.WSMsgType.CLOSE:
                return int(message.data)
            assert message.type is aiohttp.WSMsgType.TEXT, message


async def _eventually(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(5):
        while not condition():
            await asyncio.sleep(0.01)


@pytest.fixture
async def gui(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> AsyncIterator[_Gui]:
    monkeypatch.chdir(tmp_path)
    scan = _Scan()
    monkeypatch.setattr(session_module, "run_strix_scan", scan)
    runtime = WebRuntime(_args(), bind_loopback(0), open_browser=False)
    async with aiohttp.ClientSession() as http:
        running = _Gui(runtime, scan, http)
        await asyncio.wait_for(scan.started.wait(), timeout=5)
        yield running
        running.task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await running.task


def _guard(gui: _Gui) -> ActionApprovalGuard:
    guard = ActionApprovalGuard(ActionApprovalSettings())
    gui.runtime.coordinator.action_approvals = guard
    return guard


def _show_pending(monkeypatch: pytest.MonkeyPatch, guard: Any, **fields: Any) -> list[bool]:
    item = {
        "approval_id": "a1",
        "agent_id": "agent",
        "agent_name": "Agent",
        "tool": "http",
        "summary": "DELETE /orders/1",
        **fields,
    }
    decisions: list[bool] = []

    def resolve(
        _approval_id: str, approved: bool, decided_by: str | None = None, note: str = ""
    ) -> bool:
        del decided_by, note
        if decisions:
            return False
        decisions.append(approved)
        return True

    monkeypatch.setattr(guard, "pending", lambda: [item])
    monkeypatch.setattr(guard, "resolve", resolve)
    return decisions


@pytest.mark.parametrize("failed", [False, True])
def test_the_terminal_only_counts_on_a_window_that_is_there(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], failed: bool
) -> None:
    monkeypatch.setattr("strix.interface.web.runtime.open_in_browser", lambda _url: None)
    window: Any = argparse.Namespace(token="window-token", failed=failed)  # noqa: S106
    listener = bind_loopback(0)
    runtime = WebRuntime(_args(), listener, open_browser=True, window=window)
    listener.close()
    runtime._announce()
    said = capsys.readouterr().out
    assert ("window-token" in said) == failed
    assert ("Closing the tab" in said) == failed
    runtime._open_browser = False
    runtime._announce()
    assert "window-token" in capsys.readouterr().out


# --- who may connect ---------------------------------------------------------


async def test_the_page_is_served_without_any_scan_data_or_token(gui: _Gui) -> None:
    for path in ("/", "/app.js", "/app.css"):
        async with gui.http.get(gui.base + path) as response:
            body = await response.text()
            assert response.status == 200
            assert gui.token not in body
            assert "https://example.com" not in body
            assert "Set-Cookie" not in response.headers


@pytest.mark.parametrize("path", ["/", "/missing"])
async def test_every_response_carries_the_security_headers(gui: _Gui, path: str) -> None:
    async with gui.http.get(gui.base + path) as response:
        policy = response.headers["Content-Security-Policy"]
        assert "default-src 'none'" in policy
        assert "frame-ancestors 'none'" in policy
        assert "unsafe" not in policy
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Referrer-Policy"] == "no-referrer"
        assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("path", ["/", "/ws"])
async def test_a_rebound_host_name_is_refused(gui: _Gui, path: str) -> None:
    async with gui.http.get(gui.base + path, headers={"Host": "evil.example"}) as response:
        assert response.status == 403


@pytest.mark.parametrize("origin", ["http://evil.example", "http://127.0.0.1:1", "null", ""])
async def test_a_websocket_from_another_origin_is_refused(gui: _Gui, origin: str) -> None:
    with pytest.raises(aiohttp.WSServerHandshakeError) as refused:
        await gui.raw(Origin=origin)
    assert refused.value.status == 403


@pytest.mark.parametrize(
    "first", ['{"token": "wrong"}', '{"token": 5}', "[]", "not json", '{"token": "\\ud800"}']
)
async def test_a_tab_without_the_token_sees_nothing(gui: _Gui, first: str) -> None:
    websocket = await gui.raw()
    await websocket.send_str(first)
    message = await asyncio.wait_for(websocket.receive(), timeout=5)
    assert message.type is aiohttp.WSMsgType.CLOSE
    assert message.data == web_server.CLOSE_UNAUTHORIZED
    assert gui.runtime.web.tab_count == 0


async def test_a_silent_connection_is_dropped(gui: _Gui, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web_server, "AUTH_TIMEOUT", 0.05)
    assert await _close_code(await gui.raw()) == web_server.CLOSE_AUTH_TIMEOUT


async def test_silent_connections_do_not_pile_up(gui: _Gui) -> None:
    waiting = [await gui.raw() for _ in range(web_server.MAX_PENDING_AUTH)]
    with pytest.raises(aiohttp.WSServerHandshakeError) as refused:
        await gui.raw()
    assert refused.value.status == 503
    for websocket in waiting:
        await websocket.close()


async def test_finished_logins_do_not_use_up_the_waiting_slots(gui: _Gui) -> None:
    for attempt in range(web_server.MAX_PENDING_AUTH + 1):
        tab = await gui.tab(token="wrong" if attempt % 2 else None)
        await tab.close()
    await _until(await gui.tab(), lambda message: message["type"] == "state")


async def test_the_link_also_works_as_localhost(gui: _Gui) -> None:
    base = gui.base.replace("127.0.0.1", "localhost")
    host = base.removeprefix("http://")
    tab = await gui.raw(Host=host, Origin=base)
    await tab.send_json({"token": gui.token})
    await _until(tab, lambda message: message["type"] == "state")


async def test_a_closed_tab_frees_its_slot(gui: _Gui) -> None:
    tabs = [await gui.tab() for _ in range(web_server.MAX_TABS)]
    await _eventually(lambda: gui.runtime.web.tab_count == web_server.MAX_TABS)
    assert await _close_code(await gui.tab()) == web_server.CLOSE_TOO_MANY_TABS

    await tabs[0].close()
    await _eventually(lambda: gui.runtime.web.tab_count == web_server.MAX_TABS - 1)
    await _until(await gui.tab(), lambda message: message["type"] == "state")


def test_the_port_is_local_and_taken_from_the_start() -> None:
    listener = bind_loopback(0)
    try:
        assert listener.getsockname()[0] == "127.0.0.1"
        with pytest.raises(OSError, match=r".+"):
            bind_loopback(listener.getsockname()[1])
    finally:
        listener.close()


def test_the_page_itself_never_builds_markup_from_scan_data() -> None:
    sources = list(_PAGE_SOURCE.glob("*.ts*"))
    assert sources
    for source in sources:
        script = source.read_text(encoding="utf-8")
        for unsafe in (
            "innerHTML",
            "InnerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
        ):
            assert unsafe not in script, source.name


def test_shared_renderers_with_raw_markup_are_known() -> None:
    """These four only insert highlighted or escaped text. Review a fifth before adding it."""
    components = _PAGE_SOURCE.parent / "src" / "components"
    raw = {
        path.name
        for path in components.rglob("*.tsx")
        if "dangerouslySetInnerHTML" in path.read_text(encoding="utf-8")
    }
    assert raw == {"ToolCard.tsx", "PocBlock.tsx", "MdCodeBlock.tsx", "CodeDiffBlock.tsx"}


def test_the_bundle_contains_no_code_that_reports_elsewhere() -> None:
    """The renderers are shared with the viewer, whose relay and analytics must stay out."""
    script = (web_server._STATIC_DIR / "app.js").read_text(encoding="utf-8")
    for outside in ("sendBeacon", "/api/", "strix.ai", "posthog", "XMLHttpRequest", "fetch("):
        assert outside not in script


# --- what a tab sees and may do ----------------------------------------------


def _events(message: dict[str, Any]) -> list[dict[str, Any]]:
    if message["payload"].get("collection") != "events":
        return []
    return [operation["item"] for operation in message["payload"]["operations"]]


async def _all_events(tab: aiohttp.ClientWebSocketResponse) -> list[dict[str, Any]]:
    received: list[dict[str, Any]] = []

    def finished(message: dict[str, Any]) -> bool:
        received.extend(_events(message))
        return message["payload"].get("collection") == "events" and message["payload"]["done"]

    await _until(tab, finished)
    return received


async def test_a_new_tab_gets_the_log_newest_first_and_then_only_changes(gui: _Gui) -> None:
    view = gui.runtime.live_view
    for number in range(30):
        view.record_user_message("agent", f"message {number}")
    tab = await gui.tab()
    first = await _all_events(tab)
    assert [event["data"]["content"] for event in first] == [
        f"message {number}" for number in reversed(range(30))
    ]

    view._bump_event(view.events[3])
    view.record_user_message("agent", "new")
    gui.runtime.controller.notify_changed()
    changed = await _all_events(tab)
    assert {event["data"]["content"] for event in changed} == {"message 3", "new"}


async def test_a_tab_starts_with_an_empty_log(gui: _Gui) -> None:
    tab = await gui.tab()
    message = await _until(tab, lambda message: message["payload"].get("collection") == "events")
    assert message["payload"]["reset"] is True
    assert message["payload"]["operations"] == []


async def test_a_change_during_a_long_log_is_neither_lost_nor_clears_the_page(
    gui: _Gui, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(web_client, "_PIECE_BYTES", 1)
    view = gui.runtime.live_view
    for number in range(6):
        view.record_user_message("agent", f"message {number}")
    next_piece = web_client.WebClient._next_piece

    def change_a_sent_event(remaining: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if len(remaining) == 3:
            view.events[-1]["data"]["content"] = "changed after it was sent"
            view._bump_event(view.events[-1])
            gui.runtime.controller.notify_changed()
        return next_piece(remaining)

    monkeypatch.setattr(web_client.WebClient, "_next_piece", staticmethod(change_a_sent_event))
    pieces: list[dict[str, Any]] = []

    def collect(message: dict[str, Any]) -> bool:
        if message["payload"].get("collection") == "events":
            pieces.append(message["payload"])
        return any(
            event["data"]["content"] == "changed after it was sent" for event in _events(message)
        )

    await _until(await gui.tab(), collect)
    assert [piece["reset"] for piece in pieces] == [True] + [False] * 6
    assert [piece["done"] for piece in pieces] == [False] * 5 + [True, True]


async def test_an_approval_does_not_wait_for_a_long_log(
    gui: _Gui, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(web_client, "_PIECE_BYTES", 1)
    for number in range(20):
        gui.runtime.live_view.record_user_message("agent", f"message {number}")
    next_piece = web_client.WebClient._next_piece
    left: list[int] = []

    def ask_meanwhile(remaining: list[dict[str, Any]]) -> list[dict[str, Any]]:
        left.append(len(remaining))
        if len(left) == 3:
            gui.runtime.controller.error = "asked"
            gui.runtime.controller.notify_changed()
        return next_piece(remaining)

    monkeypatch.setattr(web_client.WebClient, "_next_piece", staticmethod(ask_meanwhile))
    tab = await gui.tab()
    seen = 0

    def asked(message: dict[str, Any]) -> bool:
        nonlocal seen
        seen += len(_events(message))
        return message["type"] == "state" and message["payload"]["state"]["error"] == "asked"

    await _until(tab, asked)
    assert seen < 10


async def test_a_refusal_carries_the_note_to_the_agent(gui: _Gui) -> None:
    guard = _guard(gui)
    future: asyncio.Future[str] = asyncio.get_running_loop().create_future()
    approval = _Approval({"approval_id": "a1", "agent_id": "agent", "summary": "x"}, future)
    guard._pending["a1"] = approval
    guard.event_sink = gui.runtime.capture_approval
    tab = await gui.tab()
    note = "Use your\x1b[2J own\n test object"
    result = await _command(
        tab, "approval.decide", {"approval_id": "a1", "approved": False, "note": note}
    )
    assert result["ok"], result
    assert approval.note == "Use your own test object"
    assert gui.runtime.live_view.events[-1]["data"]["content"] == (
        "Denied by you: Use your own test object"
    )


@pytest.mark.parametrize(
    ("approved", "note"), [(True, "but carefully"), (False, "x" * 501), (False, 5)]
)
async def test_an_unusable_note_decides_nothing(gui: _Gui, approved: bool, note: object) -> None:
    guard = _guard(gui)
    future: asyncio.Future[str] = asyncio.get_running_loop().create_future()
    guard._pending["a1"] = _Approval(
        {
            "approval_id": "a1",
            "agent_id": "agent",
            "summary": "x",
            "expires_at": "2099-01-01T00:00:00+00:00",
        },
        future,
    )
    tab = await gui.tab()
    result = await _command(
        tab, "approval.decide", {"approval_id": "a1", "approved": approved, "note": note}
    )
    assert not result["ok"]
    assert not future.done()


async def test_every_open_tab_receives_updates(gui: _Gui) -> None:
    tabs = [await gui.tab(), await gui.tab()]
    for tab in tabs:
        await _until(tab, lambda message: message["type"] == "state")
    gui.runtime.controller.error = "something new"
    gui.runtime.controller.notify_changed()
    for tab in tabs:
        await _until(
            tab,
            lambda message: (
                message["type"] == "state"
                and message["payload"]["state"]["error"] == "something new"
            ),
        )


async def test_a_change_reported_from_a_worker_thread_reaches_the_tab(gui: _Gui) -> None:
    tab = await gui.tab()
    await _until(tab, lambda message: message["type"] == "state")
    gui.runtime.controller.error = "from a thread"
    await asyncio.to_thread(gui.runtime.controller.notify_changed)
    await _until(
        tab,
        lambda message: (
            message["type"] == "state" and message["payload"]["state"]["error"] == "from a thread"
        ),
    )


async def test_a_tab_whose_updates_broke_is_closed_instead_of_freezing(
    gui: _Gui, monkeypatch: pytest.MonkeyPatch
) -> None:
    tab = await gui.tab()
    await _until(tab, lambda message: message["type"] == "state")

    def broken() -> dict[str, Any]:
        raise KeyError("broken")

    monkeypatch.setattr(gui.runtime.controller, "snapshot", broken)
    gui.runtime.controller.notify_changed()
    await _close_code(tab)
    await _eventually(lambda: gui.runtime.web.tab_count == 0)
    assert not gui.task.done()


async def test_an_oversized_message_closes_only_that_tab(gui: _Gui) -> None:
    tab, other = await gui.tab(), await gui.tab()
    await tab.send_str("x" * (web_server.MAX_COMMAND_BYTES + 1))
    await _close_code(tab)
    await _eventually(lambda: gui.runtime.web.tab_count == 1)
    await _until(other, lambda message: message["type"] == "state")


async def test_a_late_tab_gets_what_happened_before(gui: _Gui) -> None:
    gui.runtime.live_view.upsert_agent("early", name="Early", status="running")
    message = await _until(
        await gui.tab(),
        lambda message: (
            message["type"] == "collection_bootstrap"
            and message["payload"]["collection"] == "agents"
        ),
    )
    assert [agent["name"] for agent in message["payload"]["items"]] == ["Early"]


async def test_the_event_log_is_not_projected_for_a_tab(
    gui: _Gui, monkeypatch: pytest.MonkeyPatch
) -> None:
    projected: list[str] = []
    collection = gui.runtime.controller.collection

    def record(name: str) -> list[dict[str, Any]]:
        projected.append(name)
        return collection(name)

    monkeypatch.setattr(gui.runtime.controller, "collection", record)
    await _until(
        await gui.tab(),
        lambda message: message["payload"].get("collection") == "vulnerabilities",
    )
    assert set(projected) == {"agents", "vulnerabilities"}


@pytest.mark.parametrize("name", ["viewer.open", "setup.start", "setup.add_target", "nonsense"])
async def test_commands_outside_the_list_are_refused(gui: _Gui, name: str) -> None:
    result = await _command(await gui.tab(), name, {"target": "https://other.example"})
    assert result["ok"] is False
    assert gui.runtime.controller.targets == ["https://example.com"]
    assert gui.runtime.controller.viewer_url is None


async def test_the_first_answer_to_an_approval_wins(
    gui: _Gui, monkeypatch: pytest.MonkeyPatch
) -> None:
    decisions = _show_pending(monkeypatch, _guard(gui))
    first, second = await gui.tab(), await gui.tab()
    answer = {"approval_id": "a1", "approved": True}
    assert (await _command(first, "approval.decide", answer))["ok"] is True
    assert (await _command(second, "approval.decide", answer))["ok"] is False
    assert decisions == [True]


async def test_a_shortened_action_can_be_blocked_but_not_approved(
    gui: _Gui, monkeypatch: pytest.MonkeyPatch
) -> None:
    decisions = _show_pending(monkeypatch, _guard(gui), summary="x" * 20_000)
    tab = await gui.tab()
    approve = await _command(tab, "approval.decide", {"approval_id": "a1", "approved": True})
    assert approve["ok"] is False
    assert decisions == []
    block = await _command(tab, "approval.decide", {"approval_id": "a1", "approved": False})
    assert block["ok"] is True
    assert decisions == [False]


async def test_an_approval_is_also_announced_in_the_terminal(
    gui: _Gui, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    printed: list[str] = []
    monkeypatch.setattr(gui.runtime._console, "print", lambda text, **_kwargs: printed.append(text))
    gui.runtime.capture_approval(
        {
            "type": "requested",
            "agent_id": "a",
            "category": "deletes_data",
            "summary": "DELETE\n\x1b[31m/orders",
        }
    )
    assert printed == ["Approval needed in the web GUI: DELETE\\x0a\\x1b[31m/orders"]
    assert capsys.readouterr().out == ""


# --- lifetime ----------------------------------------------------------------


async def test_the_scan_outlives_its_tabs(gui: _Gui) -> None:
    tab = await gui.tab()
    await _until(tab, lambda message: message["type"] == "state")
    await tab.close()
    await _eventually(lambda: gui.runtime.web.tab_count == 0)
    assert not gui.task.done()
    assert gui.scan.cancelled == 0


async def test_quitting_from_two_tabs_tears_the_sandbox_down_once(gui: _Gui) -> None:
    first, second = await gui.tab(), await gui.tab()
    results = await asyncio.gather(
        _command(first, "app.quit", {}), _command(second, "app.quit", {})
    )
    assert [result["ok"] for result in results] == [True, True]
    await asyncio.wait_for(gui.task, timeout=5)
    assert (gui.scan.cancelled, gui.scan.torn_down) == (1, True)
    assert await _close_code(first) == aiohttp.WSCloseCode.GOING_AWAY


async def test_interrupting_with_open_tabs_ends_promptly_and_cleanly(gui: _Gui) -> None:
    await _until(await gui.tab(), lambda message: message["type"] == "state")
    gui.task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(gui.task, timeout=3)
    assert (gui.scan.cancelled, gui.scan.torn_down) == (1, True)


async def test_interrupting_while_stopping_still_finishes_the_teardown(gui: _Gui) -> None:
    await _command(await gui.tab(), "app.quit", {})
    await _eventually(lambda: gui.scan.cancelled == 1)
    gui.task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(gui.task, timeout=3)
    assert (gui.scan.cancelled, gui.scan.torn_down) == (1, True)


async def test_no_new_tab_while_stopping(gui: _Gui) -> None:
    tab = await gui.tab()
    await _command(tab, "app.quit", {})
    await _eventually(lambda: gui.scan.cancelled == 1)
    with pytest.raises(aiohttp.ClientError):
        await gui.tab()
    assert not gui.scan.torn_down
    assert not tab.closed


@pytest.mark.parametrize("way_out", ["quit", "interrupt"])
async def test_a_failed_scan_stays_visible_and_is_raised_at_the_end(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, way_out: str
) -> None:
    monkeypatch.chdir(tmp_path)
    scan = _Scan()
    scan.error = RuntimeError("sandbox broke")
    monkeypatch.setattr(session_module, "run_strix_scan", scan)
    monkeypatch.setattr(session_module, "report_error", lambda *_args, **_kwargs: None)
    runtime = WebRuntime(_args(), bind_loopback(0), open_browser=False)
    async with aiohttp.ClientSession() as http:
        gui = _Gui(runtime, scan, http)
        await asyncio.wait_for(scan.started.wait(), timeout=5)
        tab = await gui.tab()
        state = await _until(
            tab,
            lambda message: (
                message["type"] == "state" and message["payload"]["state"]["scan_state"] == "failed"
            ),
        )
        assert state["payload"]["state"]["error"] == "sandbox broke"
        if way_out == "quit":
            await _command(tab, "app.quit", {})
        else:
            gui.task.cancel()
        with pytest.raises(RuntimeError, match="sandbox broke"):
            await asyncio.wait_for(gui.task, timeout=5)


@pytest.mark.parametrize("open_browser", [True, False])
async def test_the_browser_opens_with_the_link_unless_told_not_to(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, open_browser: bool
) -> None:
    monkeypatch.chdir(tmp_path)
    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", opened.append)
    monkeypatch.setattr(session_module, "run_strix_scan", scan := _Scan())
    runtime = WebRuntime(_args(), bind_loopback(0), open_browser=open_browser)
    task = asyncio.create_task(runtime.run())
    await asyncio.wait_for(scan.started.wait(), timeout=5)
    if open_browser:
        await _eventually(lambda: bool(opened))
    else:
        await asyncio.sleep(0.05)
    assert opened == ([runtime.web.url] if open_browser else [])
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


# --- command line --------------------------------------------------------------


def test_gui_flags_are_split_from_the_scan_flags() -> None:
    options = parse_gui_options(
        ["-t", "https://example.com", "--port", "8123", "--hard-scope", "--no-open"]
    )
    assert (options.port, options.open_browser) == (8123, False)
    assert options.scan_argv == ["-t", "https://example.com", "--hard-scope"]


@pytest.mark.parametrize("port", ["-1", "65536", "abc"])
def test_a_bad_port_is_refused(port: str) -> None:
    with pytest.raises(SystemExit) as stopped:
        parse_gui_options([f"--port={port}"])
    assert stopped.value.code == 2


def test_a_busy_port_is_reported() -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        with pytest.raises(OSError, match=r".+"):
            bind_loopback(taken.getsockname()[1])
