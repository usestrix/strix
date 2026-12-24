"""The search for hidden paths, against a made-up site that answers like ffuf saw it."""

from __future__ import annotations

import asyncio
import base64
import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.checks import paths
from strix.core.checks.compare import compare, stored_result
from strix.core.checks.web import CheckResult
from strix.tools.coverage.baseline import BASELINE_CHECKS
from tests.test_fixed_checks import (  # noqa: F401
    SITE,
    Reports,
    Session,
    _clean,
    answers,
    checks_for,
)


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

QUICK, COMMON = [".env", "backup.zip", "logout"], ["about", "admin", "old", "dropdown.js"]
NAMES = [*QUICK, *COMMON, *(f"name{n}" for n in range(500))]


def page(status: int, body: str = "", kind: str = "text/html", to: str = "") -> dict[str, Any]:
    counts = {"length": len(body), "words": body.count(" ") + 1, "lines": body.count("\n") + 1}
    return {"status": status, **counts, "content-type": kind, "redirectlocation": to}


class Site:
    """Answers ffuf and the client. ``answer`` gets the path and how many came before."""

    def __init__(self, answer: Callable[[str, int], dict[str, Any] | None]) -> None:
        self.answer, self.asked, self.stored = answer, list[str](), ""
        self.lists = {"quickhits": QUICK, "common": NAMES}
        self.start = 200
        self.store_fails = 0

    async def execute(self, argv: list[str], _seconds: int) -> tuple[str, int]:
        if argv[0] == "cat":
            name = argv[1].rpartition("/")[2].removesuffix(".txt")
            return "\n".join(self.lists.get(name, [])), 0
        if "ffuf" not in argv[2]:
            self.stored += base64.b64decode(argv[5]).decode() if len(argv) > 5 else ""
            return "", self.store_fails
        lines = []
        for word in argv[4].split("\n"):
            found = self.answer(word, len(self.asked))
            self.asked.append(word)
            if found is not None:
                name = base64.b64encode(word.encode()).decode()
                lines.append(json.dumps({"input": {"FUZZ": name}, **found}))
        return "\n".join(lines), 0

    async def fetch(self, _requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{"status": self.start}]

    async def run(self, **options: Any) -> CheckResult:
        given = {"seconds": 60.0, "keep": lambda _result: None, "folders": ["/"], **options}
        return await paths.run(
            SITE,
            mode="standard",
            execute=self.execute,
            fetch=self.fetch,
            pause=0.1,
            agent="a",
            **given,
        )


def ordinary(word: str, _count: int) -> dict[str, Any]:
    return {
        ".env": page(200, "A=1", "text/plain"),
        "about": page(200, "about us"),
        "admin": page(403, "no"),
        "old": page(301, "", "", "/old/"),
    }.get(word, page(404, "not found"))


def everything(word: str, _count: int) -> dict[str, Any]:
    """A site that shows its start page for every address, with the address in it."""
    found = {"about": page(200, "about us"), ".env": page(200, "A=1", "text/plain")}
    return found.get(word, page(200, f"<html>start {word}</html>"))


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(paths, "_WAIT", 0.0)


async def test_what_is_there_goes_to_an_agent_the_open_pages_first() -> None:
    site = Site(ordinary)
    result = await site.run()
    assert (result.status, result.findings) == ("done", {})
    leads = result.to_json()["leads"]
    assert leads == ["200 /.env", "200 /about", "301 /old to /old/", "403 /admin"]
    assert site.stored.splitlines() == leads
    assert result.observations["left out"].startswith("1 ")
    assert "logout" not in site.asked
    assert "dropdown.js" in site.asked


async def test_a_site_that_answers_everything_shows_only_what_differs() -> None:
    result = await Site(everything).run()
    assert result.to_json()["leads"] == ["200 /.env", "200 /about"]


async def test_a_short_answer_with_as_many_words_is_not_taken_for_a_miss() -> None:
    def api(word: str, _count: int) -> dict[str, Any]:
        up, no = '{"status":"UP"}', '{"error":"no such thing"}'
        return page(200, up if word == "about" else no, "application/json")

    assert (await Site(api).run()).leads == ["200 /about"]


async def test_another_program_behind_the_site_shows_in_its_error() -> None:
    def two(word: str, _count: int) -> dict[str, Any]:
        return page(404, "{}", "application/json") if word == "about" else page(404, "no")

    assert (await Site(two).run()).leads == ["404 /about"]


async def test_many_equal_answers_are_one_line() -> None:
    def rule(word: str, count: int) -> dict[str, Any]:
        return page(403, "denied") if word.startswith("name1") else ordinary(word, count)

    result = await Site(rule).run()
    assert "403 for 111 names with the same answer, like /name1, /name10, /name11" in result.leads
    assert len(paths.open_paths(result)) == 2


async def test_a_rule_for_a_prefix_keeps_the_shortest_path() -> None:
    def rule(word: str, count: int) -> dict[str, Any]:
        return page(401, "log in") if word.startswith("name12") else ordinary(word, count)

    leads = (await Site(rule).run()).leads
    assert [lead for lead in leads if "401" in lead] == ["401 /name12"]


def _silent_404(word: str, count: int) -> dict[str, Any]:
    return page(404, "not found") if count > 250 else ordinary(word, count)


def _refuses(word: str, count: int) -> dict[str, Any]:
    return page(403, "blocked") if count > 250 else ordinary(word, count)


def _too_many(word: str, count: int) -> dict[str, Any]:
    return page(429) if count > 250 else ordinary(word, count)


def _drops(word: str, count: int) -> dict[str, Any] | None:
    return None if count > 250 else ordinary(word, count)


@pytest.mark.parametrize("block", [_refuses, _too_many, _drops])
async def test_a_target_that_blocks_ends_the_search(block: Any) -> None:
    site = Site(block)
    result = await site.run()
    assert result.status == "partial"
    assert "200 of 506 names asked" in result.reason
    # What was found before stays, the search tried once more and then stopped.
    assert "200 /.env" in result.leads
    assert len(site.asked) < 700


async def test_a_firewall_that_says_not_found_is_noticed_at_the_start_page() -> None:
    site = Site(_silent_404)

    async def fetch(_requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{"status": 404 if len(site.asked) > 250 else 200}]

    site.fetch = fetch  # type: ignore[method-assign]
    result = await site.run()
    assert (result.status, "start page answers 404" in result.reason) == ("partial", True)


async def test_one_broken_page_does_not_end_the_search() -> None:
    def broken(word: str, count: int) -> dict[str, Any]:
        return page(502, "bad") if word == "name7" else ordinary(word, count)

    result = await Site(broken).run()
    assert (result.status, "502 /name7" in result.leads) == ("done", True)


@pytest.mark.parametrize("answer", [None, page(429), page(503)])
async def test_a_target_that_never_answered_is_not_clean(answer: dict[str, Any] | None) -> None:
    result = await Site(lambda _word, _count: answer).run()
    assert result.status == "failed"


async def test_a_refused_ending_is_no_block() -> None:
    def apache(word: str, count: int) -> dict[str, Any]:
        return page(403, "no") if word.startswith(".ht") else ordinary(word, count)

    site = Site(apache)
    site.lists["common"] = [*NAMES, ".htaccess", ".htpasswd"]
    result = await site.run()
    assert (result.status, [lead for lead in result.leads if ".ht" in lead]) == ("done", [])


async def test_an_image_without_lists_skips_it() -> None:
    site = Site(ordinary)
    site.lists = {}
    assert (await site.run()).status == "skipped"


async def test_a_part_of_the_site_is_searched_too() -> None:
    site = Site(ordinary)
    await site.run(folders=["/", "/app/"])
    assert "app/.env" in site.asked


async def test_a_stopped_search_goes_on_where_it_ended() -> None:
    kept: list[CheckResult] = []
    first = Site(ordinary)
    whole = await first.run(keep=kept.append)
    before = stored_result(kept[0].to_json())
    assert before is not None
    assert (before.status, before.data[paths.ASKED]) == ("partial", "200 of 506")
    second = Site(ordinary)
    result = await second.run(before=before)
    assert "about" not in second.asked
    assert result.to_json() == whole.to_json()


async def _again(now: Callable[[str, int], dict[str, Any]], **lists: list[str]) -> dict[str, str]:
    old = stored_result((await Site(ordinary).run()).to_json())
    assert old is not None
    site = Site(now)
    site.lists |= lists
    new = stored_result((await site.run(earlier=old)).to_json())
    assert new is not None
    settings = {"mode": "standard"}
    earlier = {"checks": [old.to_json()], "rules": {paths.PATHS.id: 1}, "settings": settings}
    return {row["item"]: row["status"] for row in compare(earlier, [new], settings)}


async def test_a_retest_asks_for_the_earlier_pages_again() -> None:
    def later(word: str, count: int) -> dict[str, Any]:
        changed = {".env": page(403, "no"), "name5": page(200, "a new page")}
        return changed.get(word) or ordinary(word, count)

    assert await _again(later) == {
        "/.env answers 200": "gone",
        "/about answers 200": "unchanged",
        "/name5 answers 200": "new",
    }
    assert (await _again(later, common=[*NAMES, "more"]))["/name5 answers 200"] == "not_compared"


async def test_quick_leaves_it_out_and_a_stop_keeps_what_was_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def slow(asset: str, *_: Any, keep: Any, **__: Any) -> CheckResult:
        keep(CheckResult(paths.PATHS, asset, status="partial", reason="x", leads=["200 /a"]))
        await asyncio.sleep(60)
        raise AssertionError

    monkeypatch.setattr(paths, "run", slow)
    for mode in ("quick", "standard"):
        folder = tmp_path / mode
        folder.mkdir()
        checks = checks_for(folder, Session(lambda: json.dumps(answers())), Reports(), mode=mode)
        checks.start()
        await checks.settle(0.5)
        await checks.stop()
        stored = json.loads((folder / "checks.json").read_text())["checks"]
        found = [entry["leads"] for entry in stored if entry["id"] == paths.PATHS.id]
        assert found == ([["200 /a"]] if mode == "standard" else [])


async def test_a_rule_for_dotfiles_does_not_hide_other_paths() -> None:
    def dots(word: str, count: int) -> dict[str, Any]:
        return page(403, "no") if word.startswith(".") else ordinary(word, count)

    assert (await Site(dots).run()).leads == ["200 /about", "403 /admin", "301 /old to /old/"]


async def test_one_other_answer_among_many_short_ones_is_shown() -> None:
    def api(word: str, count: int) -> dict[str, Any]:
        if word == "name499":
            return page(200, '{"password":"x"}', "application/json")
        return page(200, "{}", "application/json") if "name1" in word else ordinary(word, count)

    assert "200 /name499" in (await Site(api).run()).leads


async def test_names_without_an_answer_are_asked_again_and_then_counted() -> None:
    def holes(word: str, count: int) -> dict[str, Any] | None:
        return None if word.startswith("name") and word[-1] == "7" else ordinary(word, count)

    site = Site(holes)
    result = await site.run()
    assert (result.status, result.reason) == ("partial", "50 names got no answer")
    assert site.asked.count("name7") == 2
    again = await Site(ordinary).run(before=stored_result(result.to_json()))
    assert again.status == "partial"


async def test_too_many_requests_at_the_second_try_is_no_hit() -> None:
    seen: set[str] = set()

    def later(word: str, count: int) -> dict[str, Any] | None:
        if word not in {"name3", "name4"}:
            return ordinary(word, count)
        first = word not in seen
        seen.add(word)
        return None if first else page(429)

    result = await Site(later).run()
    assert (result.status, result.reason) == ("partial", "2 names got no answer")
    assert not [lead for lead in result.leads if "429" in lead]


def test_a_name_too_long_for_the_stored_result_is_not_asked() -> None:
    assert paths.clean_words(["a" * 100, "b" * 60], "/" + "f" * 70 + "/") == (
        ["f" * 70 + "/" + "b" * 60],
        0,
    )


async def test_a_target_that_is_gone_later_does_not_erase_what_was_found() -> None:
    kept: list[CheckResult] = []
    await Site(ordinary).run(keep=kept.append)
    result = await Site(lambda _word, _count: None).run(before=stored_result(kept[0].to_json()))
    assert (result.status, "200 /.env" in result.leads) == ("partial", True)
    assert "no answer to a made-up name" in result.reason


async def test_a_longer_path_with_another_answer_stays() -> None:
    def rules(word: str, count: int) -> dict[str, Any]:
        if word.startswith("name12"):
            return page(200, "docs")
        return page(401, "log in") if word.startswith("name1") else ordinary(word, count)

    names = [*NAMES[:200]]
    site = Site(rules)
    site.lists["common"] = [name for name in names if not name.startswith("name1")]
    site.lists["common"] += ["name1", "name12", "name122"]
    leads = (await site.run()).leads
    assert [lead for lead in leads if "/name1" in lead] == ["200 /name12", "401 /name1"]


async def test_endless_different_answers_end_the_search(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(paths, "_MAX_HITS", 150)

    def noise(word: str, count: int) -> dict[str, Any]:
        return page(404) if word.startswith(("ao7", ".")) else page(200, "a " * count)

    result = await Site(noise).run()
    assert (result.status, "too many different answers" in result.reason) == ("partial", True)


async def test_the_http_side_is_left_to_the_https_side() -> None:
    site = Site(lambda word, _n: page(301, "", "", f"https://other.example/{word}"))
    result = await site.run(leads_to="https://other.example")
    assert (result.status, len(site.asked)) == ("not_applicable", 12)


async def test_a_file_that_could_not_be_written_is_not_named() -> None:
    site = Site(ordinary)
    site.store_fails = 126
    assert "full list" not in (await site.run()).observations


@pytest.mark.parametrize(
    ("location", "shown"),
    [
        ("/login;jsessionid=SECRET?next=/x#y", "/login"),
        ("https://user:SECRET@other.example/x", "https://other.example/{}"),
        (f"{SITE}/x/", "/{}/"),
        (f"{SITE}.evil.example/a b", f"{SITE}.evil.example/a%20b"),
        ("http://[broken/", "?"),
        ("//other.example/<b>`", "//other.example/%3Cb%3E%60"),
    ],
)
def test_where_a_path_leads_is_shown_without_secrets(location: str, shown: str) -> None:
    assert paths._target(location, SITE, "x") == shown


def test_names_that_could_change_something_are_left_out() -> None:
    bad = "del.php cart_del.php deletephoto.php dologout.asp token/revoke clearcache.php cron.sh"
    bad += " bin/reset-db.sh tmp/killer.php sendmail unsub.php mysqlcron.php actuator/shutdown"
    good = "dropdown.js model presets install.php update.php delete.sql backstop clearance"
    words, left_out = paths.clean_words(["\n".join([*bad.split(), *good.split()])])
    assert (words, left_out) == (good.split(), len(bad.split()))


def test_ffuf_does_not_use_the_proxy_of_the_agents() -> None:
    argv, _seconds = paths._command(SITE, ["a"], 0.1, "agent")
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        assert f"-u {name} " in argv[2]


async def test_a_page_that_was_in_a_group_is_not_new() -> None:
    def many(count: int) -> Any:
        some = {f"name{n}" for n in range(count)}
        return lambda word, n: page(200, "same") if word in some else ordinary(word, n)

    old, new = await Site(many(26)).run(), await Site(many(25)).run()
    settings = {"mode": "standard"}
    earlier = {"checks": [old.to_json()], "rules": {paths.PATHS.id: 1}, "settings": settings}
    rows = [row for row in compare(earlier, [new], settings) if "/name" in row["item"]]
    assert {row["status"] for row in rows} == {"not_compared"}
    assert len(rows) == 25


async def test_an_earlier_file_cannot_make_it_ask_for_a_logout() -> None:
    data = {"/logout": "200 1 1 1 text/html -", "/about": "200 1 1 1 text/html -"}
    site = Site(ordinary)
    result = await site.run(earlier=CheckResult(paths.PATHS, SITE, data=data))
    assert "logout" not in site.asked
    assert result.data["= now /about"] == "200"


async def test_folders_of_the_http_side_are_searched_on_the_https_side(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[Any, ...]] = []

    async def note(asset: str, folders: list[str], *_: Any, **more: Any) -> CheckResult:
        seen.append((asset, folders, more["leads_to"]))
        return CheckResult(paths.PATHS, asset)

    monkeypatch.setattr(paths, "run", note)
    session = Session(lambda: json.dumps(answers()))
    checks = checks_for(tmp_path, session, Reports(), mode="standard")
    checks._urls = ["http://shop.example.com/app/start", f"{SITE}/", f"{SITE}/two/"]
    await checks._slow_web_checks()
    assert seen == [
        ("http://shop.example.com", ["/app/"], SITE),
        (SITE, ["/app/", "/", "/two/"], ""),
    ]


def test_the_agents_still_get_a_row_for_the_rest() -> None:
    assert "baseline: content discovery" in {risk for risk, _how in BASELINE_CHECKS}
