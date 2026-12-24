"""The page of the web GUI in a real browser: start a scan, answer an approval, take a report.

The server is the real one, only the engine is replaced. Needs an installed Chrome and is
skipped without one, except where ``STRIX_REQUIRE_BROWSER`` is set, as in CI.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from playwright.async_api import Error, Page, async_playwright, expect

from strix.interface.web import client as web_client
from strix.interface.web import review as review_module
from strix.interface.web import server as web_server
from tests.test_web_gui import _eventually, _guard, _Gui, _show_pending, gui
from tests.test_web_past_runs import _store
from tests.test_web_setup import KEY, _Models, _own_environment, _Start, models, page


if TYPE_CHECKING:
    from collections.abc import AsyncIterator

__all__ = ["_own_environment", "gui", "models", "page"]

_TEXTS = json.loads(
    (Path(web_server.__file__).parents[1] / "viewer/frontend/gui/texts.json").read_text("utf-8")
)
START = _TEXTS["start"]
CARD = _TEXTS["card"]
LEVELS = _TEXTS["level_notes"]
DELETION = _TEXTS["approvals"]["deletes_data"]
# Longer than the pause in which the page takes no decision on a new card.
WAIT = 10_000


@pytest.fixture(autouse=True)
def _own_reviews(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(review_module, "REVIEWS_DIR", tmp_path / "reviews")


@pytest.fixture
async def browser_page() -> AsyncIterator[Page]:
    async with async_playwright() as playwright:
        try:
            browser = await playwright.chromium.launch(channel="chrome")
        except Error:
            if os.environ.get("STRIX_REQUIRE_BROWSER"):
                raise
            pytest.skip("needs an installed Chrome")
        view = await browser.new_page()
        view.set_default_timeout(WAIT)
        problems: list[str] = []
        outside: list[str] = []
        view.on("pageerror", lambda error: problems.append(str(error)))
        view.on(
            "console",
            lambda message: problems.append(message.text) if message.type == "error" else None,
        )
        view.on(
            "request",
            lambda request: (
                None if request.url.startswith("http://127.0.0.1:") else outside.append(request.url)
            ),
        )
        yield view
        await browser.close()
        assert problems == []
        assert outside == []


async def test_from_the_start_page_to_a_running_scan(page: _Start, browser_page: Page) -> None:
    view = browser_page
    await view.goto(page.runtime.web.url)
    start = view.get_by_role("button", name=START["start"])
    await expect(start).to_be_disabled(timeout=WAIT)
    assert page.token not in view.url  # not left in the history of the browser

    await view.get_by_role("textbox", name=START["model"], exact=True).fill("openai/gpt-5.4")
    await view.get_by_label(START["key"]).fill(KEY)
    await view.get_by_role("button", name=START["test"], exact=True).click()
    await expect(view.get_by_text(START["tested"])).to_be_visible(timeout=WAIT)
    await view.get_by_label(START["targets"]).fill("https://shop.example.com")
    await view.get_by_label("Brief", exact=True).fill("Test the shop")
    await view.get_by_role("radio", name="Quick").check()
    await view.get_by_label(START["budget"]).fill("12.5")
    await expect(start).to_be_enabled(timeout=WAIT)
    await start.click()

    await expect(view.get_by_label("Findings", exact=True)).to_be_visible(timeout=WAIT)
    await asyncio.wait_for(page.scan.started.wait(), 5)
    args = page.runtime.args
    assert args.targets_info[0]["details"]["target_url"] == "https://shop.example.com"
    assert (args.scan_mode, args.max_budget_usd) == ("quick", 12.5)
    assert args.user_instruction == "Test the shop"
    assert KEY not in await view.content()


async def test_a_model_that_does_not_answer_starts_nothing(
    page: _Start, models: _Models, browser_page: Page
) -> None:
    models.error = "The key was refused"
    view = browser_page
    await view.goto(page.runtime.web.url)
    await view.get_by_role("textbox", name=START["model"], exact=True).fill("openai/gpt-5.4")
    await view.get_by_label(START["key"]).fill(KEY)
    await view.get_by_label(START["targets"]).fill("https://shop.example.com")
    await view.get_by_role("button", name=START["test"], exact=True).click()

    await expect(view.get_by_text("The key was refused").first).to_be_visible(timeout=WAIT)
    await expect(view.get_by_role("button", name=START["start"])).to_be_disabled()
    assert not page.scan.started.is_set()


async def test_the_start_page_keeps_the_place_of_the_scrollbar(
    page: _Start, browser_page: Page
) -> None:
    """Without it, all tiles change their width when opening one makes the page scroll."""
    await browser_page.goto(page.runtime.web.url)
    gutter = await browser_page.locator("main.setup").evaluate(
        "page => getComputedStyle(page).scrollbarGutter"
    )
    assert gutter == "stable"


@pytest.mark.parametrize("hidden", ["", "Old", "Code changes"])
async def test_a_depth_sets_the_levels_and_a_changed_one_stays(
    page: _Start, browser_page: Page, hidden: str
) -> None:
    view = browser_page
    await view.goto(page.runtime.web.url)
    checks = view.get_by_role("region", name=LEVELS["heading"], exact=True)

    async def tile(title: str) -> str:
        return await checks.get_by_role("button", name=title).inner_text()

    async def choose(title: str, value: str) -> None:
        button = checks.get_by_role("button", name=title)
        if await button.get_attribute("aria-expanded") == "false":
            await button.click()
        await checks.get_by_role("radio", name=value).check()

    await view.get_by_role("radio", name="Standard").check()
    assert "1000 most common" in await tile("Ports")
    assert "Short lists" in await tile("Hidden paths")
    await choose("Hidden paths", "Long lists")
    await choose("Ports", "All 65535")
    await expect(checks).to_contain_text("Standard, 2 changed")
    assert "Standard: Short lists" in await tile("Hidden paths")

    # Another depth: what was not changed follows, and an equal value is no change.
    await view.get_by_role("radio", name="Deep").check()
    assert "606 templates" in await tile("Known flaws")
    await expect(checks).to_contain_text("Deep, 1 changed")
    await view.get_by_role("radio", name="Quick").check()
    await expect(checks).to_contain_text("Quick, 2 changed")

    # Without the checks only the topics are left.
    await view.get_by_role("radio", name="Old").check(force=True)
    await expect(checks.get_by_role("button", name="Ports")).to_have_count(0)
    await expect(checks.get_by_role("button", name="Agent topics")).to_be_visible()
    await view.get_by_role("radio", name="New").check(force=True)

    await checks.get_by_role("button", name=LEVELS["reset"], exact=True).click()
    await expect(checks.get_by_role("heading")).to_be_focused()
    assert "100 most common" in await tile("Ports")
    await choose("Ports", "All 65535")
    # What is hidden does not count, above all not the consent.
    if hidden == "Old":
        await view.get_by_role("radio", name="Old").check(force=True)
    elif hidden:
        await view.get_by_role("button", name=hidden).click()
        await view.get_by_role("checkbox", name="Only test what changed").check()
        await expect(checks.get_by_role("button", name="Ports")).to_have_count(0)
        # The target of this test is no repository, so nothing starts. Taking it back is enough.
        await view.get_by_role("checkbox", name="Only test what changed").uncheck()

    await view.get_by_role("textbox", name=START["model"], exact=True).fill("openai/gpt-5.4")
    await view.get_by_label(START["key"]).fill(KEY)
    await view.get_by_role("button", name=START["test"], exact=True).click()
    await view.get_by_label(START["targets"]).fill("https://shop.example.com")
    start = view.get_by_role("button", name=START["start"])
    await expect(start).to_be_enabled(timeout=WAIT)
    await start.click()
    await asyncio.wait_for(page.scan.started.wait(), 5)
    args = page.runtime.args
    assert (args.scan_mode, args.all_ports, args.check_levels) == ("quick", hidden != "Old", {})


@pytest.mark.parametrize("allowed", [True, False])
async def test_an_approval_is_answered_with_a_click(
    gui: _Gui, browser_page: Page, monkeypatch: pytest.MonkeyPatch, allowed: bool
) -> None:
    decisions = _show_pending(
        monkeypatch, _guard(gui), category="deletes_data", summary="DELETE /orders/1 <b>x</b>"
    )
    view = browser_page
    await view.goto(gui.runtime.web.url)
    card = view.get_by_role("article")

    await expect(card).to_contain_text(DELETION["title"], timeout=WAIT)
    await expect(card.get_by_label("Action")).to_have_text("DELETE /orders/1 <b>x</b>")
    assert "Approval needed" in await view.title()
    name = DELETION["allow"] if allowed else CARD["block"]
    await card.get_by_role("button", name=name, exact=True).click()

    await _eventually(lambda: bool(decisions))
    assert decisions == [allowed]


async def test_a_long_action_must_be_read_to_the_end_before_it_can_be_allowed(
    gui: _Gui, browser_page: Page, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = "\n".join(f"DELETE /orders/{number}" for number in range(200))
    _show_pending(monkeypatch, _guard(gui), category="deletes_data", summary=lines)
    view = browser_page
    await view.goto(gui.runtime.web.url)
    allow = view.get_by_role("button", name=DELETION["allow"])
    block = view.get_by_role("button", name=CARD["block"], exact=True)

    await expect(block).to_be_enabled(timeout=WAIT)
    await expect(allow).to_be_disabled()
    await view.get_by_label("Action").evaluate("box => box.scrollTo(0, box.scrollHeight)")
    await expect(allow).to_be_enabled(timeout=WAIT)


async def test_a_shortened_action_offers_no_way_to_allow_it(
    gui: _Gui, browser_page: Page, monkeypatch: pytest.MonkeyPatch
) -> None:
    _show_pending(monkeypatch, _guard(gui), category="deletes_data", truncated=True)
    view = browser_page
    await view.goto(gui.runtime.web.url)

    await expect(view.get_by_text(CARD["too_long"])).to_be_visible(timeout=WAIT)
    await expect(view.get_by_role("button", name=DELETION["allow"])).to_have_count(0)


async def test_the_report_of_an_earlier_scan_is_downloaded(
    gui: _Gui, browser_page: Page, tmp_path: Path
) -> None:
    _store(tmp_path)
    view = browser_page
    await view.goto(gui.runtime.web.url)
    await view.get_by_role("button", name="Scans", exact=True).click()
    await view.get_by_role("dialog").get_by_role("button", name="shop").click()
    await view.get_by_role("button", name="Stored XSS").click()
    await expect(view.get_by_label("Finding", exact=True)).to_contain_text("Stored XSS")

    await view.get_by_role("button", name="Report", exact=True).click()
    async with view.expect_download() as waiting:
        await view.get_by_role("button", name="Download", exact=True).click()
    download: Any = await waiting.value
    assert download.suggested_filename.endswith(".html")
    assert "Stored XSS" in Path(await download.path()).read_text("utf-8")


async def test_the_list_of_scans_stays_open_when_the_first_state_arrives_late(
    gui: _Gui, browser_page: Page, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _store(tmp_path)
    clicked = asyncio.Event()
    send_overview = web_client.WebClient._send_overview

    async def late(client: web_client.WebClient) -> None:
        await clicked.wait()
        await send_overview(client)

    monkeypatch.setattr(web_client.WebClient, "_send_overview", late)
    view = browser_page
    await view.goto(gui.runtime.web.url)
    await view.get_by_role("button", name="Scans", exact=True).click()
    clicked.set()
    # This text is only there once the state has arrived.
    await expect(view.get_by_text("Scan running", exact=True)).to_be_visible(timeout=WAIT)
    await expect(view.get_by_role("dialog").get_by_role("button", name="shop")).to_be_visible()


async def test_a_wrong_link_shows_nothing_of_the_scan(gui: _Gui, browser_page: Page) -> None:
    view = browser_page
    await view.goto(gui.base + "/#token=wrong")
    await expect(view.get_by_text(_TEXTS["connection"]["refused"]).first).to_be_visible(
        timeout=WAIT
    )
    assert "example.com" not in await view.content()
