"""Signing in again from the page while the scan waits for it."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import sign_in_again
from strix.llm.provider_errors import SIGN_IN_LOST
from tests.test_web_gui import _command, _eventually, _Gui, _until, gui


if TYPE_CHECKING:
    from collections.abc import Callable

    import aiohttp

    from strix.llm.provider_errors import SignInLoss


__all__ = ["gui"]


class _SignIn:
    """Stands in for the sign-in with AWS or ChatGPT."""

    def __init__(self) -> None:
        self.profiles: list[str] = []
        self.device_codes: list[bool] = []
        self.confirmed = asyncio.Event()
        self.error: Exception | None = None
        self.cancelled = False

    async def aws(
        self, profile: str, show: Callable[[str, str], None], *, opens: bool, device_code: bool
    ) -> None:
        self.profiles.append(profile)
        self.device_codes.append(device_code)
        await self._run(show, opens=opens)

    async def chatgpt(self, show: Callable[[str, str], None], *, opens: bool) -> None:
        await self._run(show, opens=opens)

    async def _run(self, show: Callable[[str, str], None], *, opens: bool) -> None:
        assert not opens
        show("https://device.example/start", "ABCD-EFGH")
        try:
            await self.confirmed.wait()
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        if self.error is not None:
            raise self.error


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch) -> _SignIn:
    provider = _SignIn()
    monkeypatch.setattr(sign_in_again, "sign_in_to_aws", provider.aws)
    monkeypatch.setattr(sign_in_again, "sign_in_to_chatgpt", provider.chatgpt)
    monkeypatch.setenv("AWS_PROFILE_NAME", "work")
    return provider


async def _lose(gui: _Gui, reason: SignInLoss = "aws_signed_out") -> None:
    coordinator = gui.runtime.coordinator
    if "root" not in coordinator.statuses:
        await coordinator.register("root", "root", None)
    await coordinator.pause_for_provider("root", reason, SIGN_IN_LOST[reason])


async def _shown(
    tab: aiohttp.ClientWebSocketResponse, wanted: Callable[[Any], bool]
) -> dict[str, Any] | None:
    message = await _until(
        tab,
        lambda message: (
            message["type"] == "state" and wanted(message["payload"]["state"]["sign_in"])
        ),
    )
    shown: dict[str, Any] | None = message["payload"]["state"]["sign_in"]
    return shown


async def test_signing_in_on_the_page_lets_the_scan_go_on(gui: _Gui, provider: _SignIn) -> None:
    tab = await gui.tab()
    assert await _shown(tab, lambda lost: lost is None) is None
    await _lose(gui)
    assert await _shown(tab, bool) == {
        "service": "aws",
        "aws_profile": "work",
        "signing_in": False,
        "sign_in": None,
        "error": "",
    }

    # A profile from the page is ignored: only the one the scan uses can help.
    answer = await _command(tab, "signin.start", {"aws_profile": "other"})
    assert answer["ok"], answer
    lost = await _shown(tab, lambda lost: bool(lost and lost["sign_in"]))
    assert lost is not None
    assert lost["sign_in"] == {"url": "https://device.example/start", "code": "ABCD-EFGH"}
    assert provider.profiles == ["work"]
    assert not (await _command(tab, "signin.start", {}))["ok"]

    provider.confirmed.set()
    assert await _shown(tab, lambda lost: lost is None) is None
    assert gui.runtime.coordinator.pause_reason is None


async def test_a_failed_sign_in_says_why_and_can_be_repeated(gui: _Gui, provider: _SignIn) -> None:
    tab = await gui.tab()
    await _lose(gui, "chatgpt_signed_out")
    provider.confirmed.set()
    provider.error = ValueError("not confirmed in time")
    await _command(tab, "signin.start", {})
    await _shown(tab, lambda lost: bool(lost and lost["error"] == "not confirmed in time"))
    assert gui.runtime.coordinator.pause_reason == "chatgpt_signed_out"

    provider.error = OSError("/Users/someone/.aws is not writable")
    await _eventually(lambda: gui.runtime.sign_in._task is None)
    await _command(tab, "signin.start", {})
    lost = await _shown(tab, lambda lost: bool(lost and "log" in lost["error"]))
    assert lost is not None
    assert "someone" not in str(lost)

    provider.error = None
    await _eventually(lambda: gui.runtime.sign_in._task is None)
    await _command(tab, "signin.start", {})
    await _eventually(lambda: gui.runtime.coordinator.pause_reason is None)


async def test_a_sign_in_elsewhere_ends_the_wait_and_the_open_one(
    gui: _Gui, provider: _SignIn
) -> None:
    tab = await gui.tab()
    await _lose(gui)
    await _command(tab, "signin.start", {})
    await _eventually(lambda: bool(provider.profiles))
    assert (await _command(tab, "signin.resume", {}))["ok"]
    await _eventually(lambda: provider.cancelled)
    assert gui.runtime.coordinator.pause_reason is None


async def test_cancelling_keeps_the_scan_waiting(gui: _Gui, provider: _SignIn) -> None:
    tab = await gui.tab()
    await _lose(gui)
    await _command(tab, "signin.start", {})
    await _eventually(lambda: bool(provider.profiles))
    assert (await _command(tab, "signin.cancel", {}))["ok"]
    await _eventually(lambda: provider.cancelled)
    assert gui.runtime.coordinator.pause_reason == "aws_signed_out"


@pytest.mark.usefixtures("provider")
@pytest.mark.parametrize("command", ["signin.start", "signin.resume"])
async def test_no_other_pause_is_shown_or_lifted(gui: _Gui, command: str) -> None:
    tab = await gui.tab()
    coordinator = gui.runtime.coordinator
    await coordinator.register("root", "root", None)
    await coordinator.pause_for_provider("root", "provider_quota", "out of credits")
    assert not (await _command(tab, command, {}))["ok"]
    assert coordinator.pause_reason == "provider_quota"
    assert gui.runtime.sign_in.snapshot() is None


async def test_the_page_can_ask_for_a_device_code(gui: _Gui, provider: _SignIn) -> None:
    tab = await gui.tab()
    await _lose(gui)
    assert not (await _command(tab, "signin.start", {"device_code": "yes"}))["ok"]
    for wanted in (False, True):
        assert (await _command(tab, "signin.start", {"device_code": wanted}))["ok"]
        await _eventually(lambda wanted=wanted: provider.device_codes[-1:] == [wanted])
        await _command(tab, "signin.cancel", {})
        await _eventually(lambda: gui.runtime.sign_in._task is None)
    assert provider.device_codes == [False, True]


async def test_quitting_ends_an_open_sign_in(gui: _Gui, provider: _SignIn) -> None:
    tab = await gui.tab()
    await _lose(gui)
    await _command(tab, "signin.start", {})
    await _eventually(lambda: bool(provider.profiles))
    await _command(tab, "app.quit", {})
    await asyncio.wait_for(gui.task, 5)
    assert provider.cancelled
    with pytest.raises(RuntimeError):
        await gui.runtime.sign_in.handle("signin.start", {})


@pytest.mark.usefixtures("provider")
async def test_the_card_stays_while_other_agents_wait_after_the_root_failed(gui: _Gui) -> None:
    tab = await gui.tab()
    await _lose(gui)
    coordinator = gui.runtime.coordinator
    await coordinator.register("child", "child", "root")
    await coordinator.set_status("root", "failed", error="boom")
    await _eventually(lambda: gui.runtime.controller.scan_state == "failed")
    assert gui.runtime.sign_in.snapshot() is not None
    assert (await _command(tab, "signin.resume", {}))["ok"]


@pytest.mark.usefixtures("provider")
async def test_the_terminal_says_once_that_the_scan_waits(
    gui: _Gui, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines: list[str] = []
    monkeypatch.setattr(
        gui.runtime._console, "print", lambda text, **_kwargs: lines.append(str(text))
    )
    await _lose(gui)
    await _eventually(lambda: bool(lines))
    await asyncio.sleep(1.1)
    assert len(lines) == 1
    assert "sign in" in lines[0]
