"""A closed scan makes room for the next one, in a fresh process behind the same page."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import textwrap
import time
from typing import TYPE_CHECKING, Any

import aiohttp
import pytest

from strix.interface.web import next_scan
from strix.interface.web import server as web_server
from strix.interface.web.server import bind_loopback
from tests.test_web_gui import _close_code, _command, _until, gui  # noqa: F401 - fixture
from tests.test_web_setup import _own_environment, models, page  # noqa: F401 - fixtures


if TYPE_CHECKING:
    from pathlib import Path

    from tests.test_web_gui import _Gui
    from tests.test_web_setup import _Start

SECRET = "key-" + "z9y8x7w6"


async def test_closing_ends_the_scan_and_keeps_the_port(gui: _Gui) -> None:  # noqa: F811
    tabs = [await gui.tab(), await gui.tab()]
    port = gui.runtime._listener.getsockname()[1]
    assert (await _command(tabs[0], "run.close", {}))["ok"]
    for tab in tabs:
        assert await _close_code(tab) == web_server.CLOSE_NEXT_SCAN
    following = await asyncio.wait_for(gui.task, 5)
    assert gui.scan.torn_down
    assert following is not None
    assert (following.token, following.failed) == (gui.token, False)
    assert following.listener.getsockname()[1] == port
    with pytest.raises(OSError, match=r".+"):
        bind_loopback(port)
    following.listener.close()


async def test_a_failed_scan_can_be_closed_too(gui: _Gui) -> None:  # noqa: F811
    tab = await gui.tab()
    assert gui.runtime.scan_task is not None
    gui.runtime.scan_error = RuntimeError("provider down")
    assert (await _command(tab, "run.close", {}))["ok"]
    following = await asyncio.wait_for(gui.task, 5)
    assert following is not None
    assert following.failed
    following.listener.close()


@pytest.mark.parametrize("how", ["tab", "ctrl-c"])
async def test_quitting_wins_while_a_scan_is_being_closed(
    gui: _Gui,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    how: str,
) -> None:
    release = asyncio.Event()
    tear_down = gui.runtime.quit

    async def slow() -> None:
        await release.wait()
        await tear_down()

    monkeypatch.setattr(gui.runtime, "quit", slow)
    tabs = [await gui.tab(), await gui.tab()]
    port = gui.runtime._listener.getsockname()[1]
    assert (await _command(tabs[0], "run.close", {}))["ok"]
    assert (await _command(tabs[0], "run.close", {}))["ok"]
    if how == "tab":
        assert (await _command(tabs[1], "app.quit", {}))["ok"]
    else:
        gui.task.cancel()
        await asyncio.sleep(0.05)
    assert "quitting" in (await _command(tabs[0], "run.close", {}))["error"]["message"]
    release.set()
    for tab in tabs:
        assert await _close_code(tab) == aiohttp.WSCloseCode.GOING_AWAY
    if how == "tab":
        assert await asyncio.wait_for(gui.task, 5) is None
    else:
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(gui.task, 5)
    bind_loopback(port).close()


async def test_there_is_nothing_to_close_on_the_start_page(page: _Start) -> None:  # noqa: F811
    tab = await page.tab()
    answer = await _command(tab, "run.close", {})
    assert "no scan to close" in answer["error"]["message"]
    assert not page.task.done()


# --- with real processes ----------------------------------------------------------

# Everything is real but Docker and the scan. Closing is only possible once a scan runs,
# so this starts one without the start page.
_PROGRAM = '''
import asyncio, importlib, os, sys
from pathlib import Path
from types import SimpleNamespace
from strix.interface import app_window
from strix.interface.tui import runtime as session
from strix.interface.web import next_scan, runtime, setup

program = importlib.import_module("strix.interface.main")

# Stands in for the window: a file is the operator who closes it.
WINDOW = """
import json, pathlib, sys, time
folder = pathlib.Path(sys.argv[1])
start = json.loads(sys.stdin.readline())
link = f"http://127.0.0.1:{start['port']}/#token={start['token']}"
(folder / "link").write_text(link)
print("ready", flush=True)
while not (folder / f"close {start['token']}").exists():
    time.sleep(0.05)
"""

async def scan(**_kwargs):
    # As the engine does for an OpenAI-compatible address.
    os.environ["OPENAI_API_KEY"] = os.environ["LLM_API_KEY"]
    await asyncio.Event().wait()

class Models:
    def __init__(self, _startup): pass
    def warm(self): pass
    def close(self): pass
    async def ask(self, environment): return {"answer": "OK", "seconds": 0.1}

setup.ModelChecker = Models
session.run_strix_scan = scan
session.telemetry_start = lambda _args: None
program.check_docker_installed = program.pull_docker_image = lambda: None
program.posthog = program.scarf = SimpleNamespace(end=lambda *_a, **_k: None)
program.prompt_update_if_available = lambda _console: False
program.start_background_check = lambda: None
program.notify_update = lambda _console: None
next_scan._command = lambda: [sys.executable, __file__, "gui", "--worker"]
program._require_app = lambda: None
program._can_open_browser = lambda _listener: "app" in sys.argv
app_window.window_command = lambda: [sys.executable, "-c", WINDOW, os.getcwd()]
print("process", os.getpid(), file=sys.stderr, flush=True)
program.main()
'''


# What the engine wrote into the environment of one scan is not there in the next.
_MAIN = """
def warm_up():
    # The first thing after the environment of the next scan was set.
    print("copied key", "OPENAI_API_KEY" in os.environ, file=sys.stderr, flush=True)
program.start_import_warmup = warm_up
program.wait_for_import_warmup = lambda: None
program.main()
"""


class _Program:
    def __init__(self, folder: Path, *, in_window: bool) -> None:
        self._in_window = in_window
        start = ["app"] if in_window else ["gui", "--no-open"]
        script = folder / "program.py"
        script.write_text(textwrap.dedent(_PROGRAM).replace("program.main()", _MAIN))
        self.log = folder / "log"
        environment = {
            name: value
            for name, value in os.environ.items()
            if not name.startswith(("STRIX_", "LLM_", "OPENAI_", "AWS_"))
        }
        with self.log.open("wb") as log:
            self.process = subprocess.Popen(  # noqa: S603
                [sys.executable, str(script), *start, "--rate-limit", "7"],
                cwd=folder,
                env={
                    **environment,
                    "HOME": str(folder),
                    "PYTHONPATH": os.pathsep.join(filter(None, sys.path)),
                    "EXA_API_KEY": SECRET,
                },
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                start_new_session=True,
            )

    async def link(self) -> str:
        if not self._in_window:
            return "http://127.0.0.1" + await self.line("http://127.0.0.1")
        await self.line("Keep this terminal open. Close the window")
        async with asyncio.timeout(10):
            while not (link := self.log.parent / "link").exists():
                await asyncio.sleep(0.05)
        return link.read_text()

    async def line(self, start: str, count: int = 1) -> str:
        """The rest of the ``count``-th line that starts like this."""
        async with asyncio.timeout(40):
            while True:
                found = [
                    line.strip()
                    for line in self.log.read_text(errors="replace").splitlines()
                    if line.strip().startswith(start)
                ]
                if len(found) >= count:
                    return found[count - 1].removeprefix(start)
                assert self.process.poll() is None, self.log.read_text(errors="replace")
                await asyncio.sleep(0.05)


def _alive(process_id: int) -> bool:
    try:
        os.kill(process_id, 0)
    except ProcessLookupError:
        return False
    return True


async def _connect(http: aiohttp.ClientSession, url: str) -> aiohttp.ClientWebSocketResponse:
    base, _, token = url.partition("/#token=")
    tab = await http.ws_connect(f"{base}/ws", headers={"Origin": base})
    await tab.send_json({"token": token})
    return tab


async def _launch(tab: aiohttp.ClientWebSocketResponse, **connection: str) -> None:
    def setup(message: dict[str, Any]) -> dict[str, Any]:
        found: dict[str, Any] = message["payload"].get("state", {}).get("setup") or {}
        return found

    if connection:
        assert (await _command(tab, "setup.connect", connection))["ok"]
    state = await _until(tab, lambda message: bool(setup(message).get("verified")))
    launch = {
        "connection": setup(state)["verified"],
        "targets": ["https://shop.example"],
        "scan_mode": "quick",
        "brief": "",
        "hard_scope": True,
        "scope_allow": ["api.shop.example"],
        "max_budget_usd": 12.5,
    }
    answer = await _command(tab, "setup.launch", launch)
    assert answer["ok"], answer
    await _until(tab, lambda m: m["payload"].get("state", {}).get("scan_state") == "running")


@pytest.mark.skipif(sys.platform == "win32", reason="signals and process groups of POSIX")
@pytest.mark.parametrize("ending", ["quit", "ctrl-c", "killed", "window"])
async def test_scans_follow_each_other_behind_one_link(tmp_path: Path, ending: str) -> None:
    program = _Program(tmp_path, in_window=ending == "window")
    try:
        first = int(await program.line("process "))
        url = await program.link()
        async with aiohttp.ClientSession() as http:
            tab = await _connect(http, url)
            chosen = {"path": str(tmp_path), "new_folder": "customer"}
            assert (await _command(tab, "folder.open", chosen))["ok"]
            await _launch(tab, model="openai/some-model", api_key=SECRET)
            # The worker is only there after the first scan was closed.
            assert (await _command(tab, "run.close", {}))["ok"]
            assert await _close_code(tab) == web_server.CLOSE_NEXT_SCAN

            # Connects at once: the port was never free, so the request waits in line.
            async with asyncio.timeout(40):
                tab = await _connect(http, url)
                second = int(await program.line("process ", 2))
                assert second != first
                assert await program.line("copied key ", 2) == "False"
                # The model of the first scan is still chosen, with its key.
                defaults = (await _command(tab, "setup.defaults", {}))["result"]
                assert (defaults["hard_scope"], defaults["max_budget_usd"]) == (True, 12.5)
                assert defaults["scope_allow"] == []
                await _launch(tab)
            records = sorted(
                (
                    json.loads(path.read_text())
                    for path in tmp_path.glob("customer/amberowl_runs/*/run.json")
                ),
                key=lambda record: str(record["start_time"]),
            )
            assert [record["rate_limit"] for record in records] == [7, 7]
            assert [record["status"] for record in records] == ["stopped", "running"]
            command = subprocess.run(  # noqa: S603
                ["/bin/ps", "eww", "-o", "command=", "-p", str(second)],
                check=False,
                capture_output=True,
                text=True,
            ).stdout
            assert "--worker" in command
            assert SECRET not in command
            assert url.partition("#token=")[2] not in command

            if ending == "quit":
                assert (await _command(tab, "app.quit", {}))["ok"]
            elif ending == "ctrl-c":
                os.killpg(first, signal.SIGINT)
            elif ending == "window":
                # The one from the first scan, which knows the page of every scan.
                (tmp_path / f"close {url.partition('=')[2]}").touch()
            else:
                program.process.kill()
            await asyncio.to_thread(program.process.wait, 20)
            async with asyncio.timeout(20):
                while _alive(second):
                    await asyncio.sleep(0.05)
        log = program.log.read_text()
        assert "Traceback" not in log
        assert SECRET not in log
        assert (url.partition("#token=")[2] in log) == (ending != "window")
        with socket.socket() as probe:
            assert probe.connect_ex(("127.0.0.1", int(url.split(":")[2].split("/")[0]))) != 0
    finally:
        if program.process.poll() is None:
            os.killpg(program.process.pid, signal.SIGKILL)
            program.process.wait()


def test_a_process_that_cannot_start_ends_the_program(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        next_scan, "_command", lambda: [sys.executable, "-c", "raise SystemExit(3)"]
    )
    listener = bind_loopback(0)
    following = next_scan.NextScan(
        listener,
        "t",
        opens_browser=False,
        environment=dict(os.environ),
        options={},
        folder=str(tmp_path),
    )
    started = time.monotonic()
    assert next_scan.serve_next_scans(following) == 3
    assert time.monotonic() - started < 10
    assert listener.fileno() == -1
