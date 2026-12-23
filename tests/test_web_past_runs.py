"""Scans of the folder in the web GUI: the list, an earlier one read-only, chosen names."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any

import aiohttp
import pytest

from strix.interface.scan_setup import prepare_run
from strix.interface.utils import chosen_run_name, generate_run_name
from strix.interface.web import review as review_module
from strix.interface.web.review import Review
from strix.interface.web.run_list import list_runs
from strix.interface.web.server import MAX_TABS
from strix.report.state import ReportState
from tests.test_web_gui import _args, _close_code, _command, _eventually, _Gui, _until, gui


if TYPE_CHECKING:
    from pathlib import Path


__all__ = ["gui"]


@pytest.fixture(autouse=True)
def _own_reviews(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(review_module, "REVIEWS_DIR", tmp_path / "reviews")


def _store(folder: Path, name: str = "shop", runs: str = "amberowl_runs") -> Path:
    run_dir = folder / runs / name
    state = run_dir / ".state"
    state.mkdir(parents=True)
    files: dict[Path, Any] = {
        run_dir / "run.json": {
            "run_name": name,
            "status": "running",
            "start_time": "2026-05-01T10:00:00+00:00",
            "targets_info": [{"original": "https://shop.example"}],
        },
        run_dir / "vulnerabilities.json": [
            {
                "id": "vuln-0001",
                "title": "Stored XSS",
                "severity": "high",
                "timestamp": "2026-05-01",
            }
        ],
        run_dir / "retest.json": {
            "findings": [{"id": "vuln-0009", "title": "Old", "status": "fixed"}]
        },
        state / "agents.json": {
            "statuses": {"root": "running", "helper": "completed"},
            "names": {"root": "Root Agent"},
            "parent_of": {"helper": "root"},
        },
        state / "authz_matrix.json": [
            {
                "request_id": "7",
                "method": "GET",
                "url": "https://shop.example/a?token=abc123def",
                "verdict": "inconclusive",
                "results": [],
            },
            "damaged",
        ],
    }
    for path, content in files.items():
        path.write_text(json.dumps(content), encoding="utf-8")
    return run_dir


async def _open(gui: _Gui, name: str) -> Any:
    websocket = await gui.raw()
    await websocket.send_json({"token": gui.token, "run": name})
    return websocket


async def _shown(websocket: Any) -> dict[str, Any]:
    """The state and every collection of a tab that has just connected."""
    seen: dict[str, Any] = {}
    wanted = {"state", "agents", "vulnerabilities", "leads", "retest", "events"}
    while wanted - seen.keys():
        message = await _until(
            websocket, lambda m: m["type"] == "state" or m["type"].startswith("collection_")
        )
        payload = message["payload"]
        if message["type"] == "state":
            seen.setdefault("state", payload["state"])
        else:
            operations = [op["item"] for op in payload.get("operations", []) if "item" in op]
            seen.setdefault(payload["collection"], payload.get("items") or operations)
    return seen


async def test_the_list_names_every_scan_and_marks_the_current_one(
    gui: _Gui, tmp_path: Path
) -> None:
    _store(tmp_path)
    _store(tmp_path, "older", runs="strix_runs")
    tab = await gui.tab()

    answer = (await _command(tab, "runs.list", {}))["result"]

    assert answer["folder"] == str(tmp_path)
    assert {run["name"]: run["current"] for run in answer["runs"]} == {
        "shop": False,
        "older": False,
        "web-test": True,
    }
    assert next(run for run in answer["runs"] if run["name"] == "shop")["findings"] == 1


async def test_an_earlier_scan_shows_what_it_stored(gui: _Gui, tmp_path: Path) -> None:
    _store(tmp_path)
    shown = await _shown(await _open(gui, "shop"))

    state = shown["state"]
    assert (state["past"], state["run"]) == ("shop", "web-test")
    assert state["targets"] == ["https://shop.example"]
    assert (state["model"], state["sign_in"]) == ("", None)
    assert [finding["title"] for finding in shown["vulnerabilities"]] == ["Stored XSS"]
    # Nothing of a stored scan is running, whatever its files say.
    assert {agent["id"]: agent["status"] for agent in shown["agents"]} == {
        "root": "stopped",
        "helper": "completed",
    }
    assert [lead["request_id"] for lead in shown["leads"]] == ["7"]
    assert "abc123def" not in json.dumps(shown["leads"])
    assert [(row["id"], row["status"]) for row in shown["retest"]] == [("vuln-0009", "fixed")]


async def test_looking_at_an_earlier_scan_changes_neither_scan(gui: _Gui, tmp_path: Path) -> None:
    run_dir = _store(tmp_path)
    before = {path: path.read_bytes() for path in run_dir.rglob("*") if path.is_file()}
    past = await _open(gui, "shop")
    await _shown(past)

    for command in ("app.quit", "run.close", "agent.stop", "agent.send_message", "setup.launch"):
        assert (await _command(past, command, {"agent_id": "root", "message": "x"}))["ok"] is False
    await past.close()

    assert {path: path.read_bytes() for path in run_dir.rglob("*") if path.is_file()} == before
    assert not gui.task.done()
    current = await _shown(await gui.tab())
    assert "past" not in current["state"]
    assert current["vulnerabilities"] == []


async def test_notes_and_reports_belong_to_the_scan_that_is_shown(
    gui: _Gui, tmp_path: Path
) -> None:
    _store(tmp_path)
    past = await _open(gui, "shop")
    note = {"id": "vuln-0001", "status": "confirmed", "note": "checked", "revision": 0}
    assert (await _command(past, "review.save", note))["ok"] is True

    listed = await _command(past, "report.templates", {"path": str(tmp_path)})
    assert listed["result"]["templates"] == []
    built = await _command(past, "report.export", {"format": "html", "include_notes": True})
    async with gui.http.get(gui.base + built["result"]["url"]) as response:
        page = await response.text()

    assert built["result"]["name"] == "report-shop.html"
    assert "Stored XSS" in page
    assert "checked" in page
    assert (await _command(await gui.tab(), "review.save", note))["ok"] is False


async def test_a_report_names_the_files_an_earlier_scan_could_not_write(
    gui: _Gui, tmp_path: Path
) -> None:
    record_path = _store(tmp_path) / "run.json"
    record = json.loads(record_path.read_text(encoding="utf-8"))
    record["artifact_errors"] = {"compliance.json": "disk full"}
    record_path.write_text(json.dumps(record), encoding="utf-8")
    built = await _command(await _open(gui, "shop"), "report.export", {"format": "html"})
    assert built["result"]["incomplete"] == ["compliance.json"]


@pytest.mark.parametrize("name", ["missing", "../shop", "/etc", ".", "amberowl_runs/shop"])
async def test_only_a_stored_scan_can_be_opened(gui: _Gui, tmp_path: Path, name: str) -> None:
    _store(tmp_path)
    assert await _close_code(await _open(gui, name)) == 4404


async def test_a_damaged_scan_is_refused_without_touching_its_files(
    gui: _Gui, tmp_path: Path
) -> None:
    findings = _store(tmp_path) / "vulnerabilities.json"
    findings.write_text("{broken", encoding="utf-8")
    assert await _close_code(await _open(gui, "shop")) == 4404
    assert findings.read_text(encoding="utf-8") == "{broken"


async def test_an_earlier_scan_needs_the_token_too(gui: _Gui, tmp_path: Path) -> None:
    _store(tmp_path)
    websocket = await gui.raw()
    await websocket.send_json({"token": "wrong", "run": "shop"})
    assert await _close_code(websocket) == 4401


async def test_the_name_of_the_current_scan_opens_the_running_one(gui: _Gui) -> None:
    shown = await _shown(await _open(gui, "web-test"))
    assert "past" not in shown["state"]


async def test_an_earlier_scan_says_when_the_current_one_needs_someone(
    gui: _Gui, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _store(tmp_path)
    past = await _open(gui, "shop")
    assert (await _shown(past))["state"]["current_needs_you"] is False

    snapshot = gui.runtime.controller.snapshot
    monkeypatch.setattr(
        gui.runtime.controller, "snapshot", lambda: {**snapshot(), "pending_approval_count": 1}
    )
    gui.runtime.web.notify_changed()

    message = await _until(
        past, lambda m: m["type"] == "state" and m["payload"]["state"]["current_needs_you"]
    )
    assert message["payload"]["state"]["pending_approval_count"] == 0


async def test_a_scan_is_read_again_after_its_last_tab_closed(gui: _Gui, tmp_path: Path) -> None:
    findings = _store(tmp_path) / "vulnerabilities.json"
    first, second = await _open(gui, "shop"), await _open(gui, "shop")
    await _shown(first)
    await _shown(second)
    findings.write_text("[]", encoding="utf-8")
    await first.close()
    assert len((await _shown(await _open(gui, "shop")))["vulnerabilities"]) == 1

    for client in list(gui.runtime.web._clients):
        await client._websocket.close()
    async with asyncio.timeout(5):
        while gui.runtime.web.tab_count:
            await asyncio.sleep(0.01)
    assert (await _shown(await _open(gui, "shop")))["vulnerabilities"] == []


def test_notes_saved_by_another_amberowl_are_not_overwritten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    _store(tmp_path)
    states = [ReportState("shop"), ReportState("shop")]
    for state in states:
        state.hydrate_from_run_dir()
    one, two = (Review(lambda state=state: state, lambda: None) for state in states)
    assert one.items() == two.items() == []
    one.save({"id": "scan", "status": "", "note": "first", "revision": 0})

    with pytest.raises(ValueError, match="another tab"):
        two.save({"id": "scan", "status": "", "note": "second", "revision": 0})

    assert [item["note"] for item in two.items()] == ["first"]
    two.save({"id": "scan", "status": "", "note": "both", "revision": 1})
    with pytest.raises(ValueError, match="another tab"):
        one.save({"id": "vuln-0001", "status": "fixed", "note": "", "revision": 1})
    one.save({"id": "vuln-0001", "status": "fixed", "note": "", "revision": 0})
    assert [item["note"] for item in one.items()] == ["both", ""]


@pytest.mark.parametrize(
    ("typed", "name"),
    [
        ("Kunde A, Abnahme", "kunde-a-abnahme"),
        ("Müller & Söhne / Straße", "muller-sohne-strasse"),
        ("../../etc/passwd", "etc-passwd"),
        ("x" * 90, "x" * 60),
    ],
)
def test_a_typed_name_becomes_a_folder_name(typed: str, name: str) -> None:
    assert chosen_run_name(typed) == name


@pytest.mark.parametrize("typed", ["...", "日本", "/"])
def test_a_name_without_letters_is_refused(typed: str) -> None:
    with pytest.raises(ValueError, match="letter or a digit"):
        chosen_run_name(typed)


def test_a_chosen_name_still_ends_in_something_of_its_own() -> None:
    # Clones and API specs of all folders are in one temporary place, under this name.
    names = {generate_run_name([], "shop") for _ in range(20)}
    assert len(names) > 1
    assert all(name.startswith("shop_") for name in names)


@pytest.mark.parametrize(
    "damage",
    [
        b"\xff\xfe",
        b"[" * 200_000,
        b'{"targets_info": 5, "status": {}}',
        b'{"targets_info": [{"original": 5}]}',
    ],
)
def test_one_damaged_scan_does_not_take_the_list_away(
    damage: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    _store(tmp_path)
    broken = _store(tmp_path, "broken")
    (broken / "run.json").write_bytes(damage)
    (broken / "vulnerabilities.json").write_bytes(damage)
    assert {run["name"] for run in list_runs("")["runs"]} == {"shop", "broken"}


def test_the_list_reads_only_regular_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    findings = _store(tmp_path) / "vulnerabilities.json"
    findings.unlink()
    findings.symlink_to("/dev/zero")
    assert [run["findings"] for run in list_runs("")["runs"]] == [0]


async def test_missing_parts_of_a_damaged_scan_are_named(gui: _Gui, tmp_path: Path) -> None:
    (_store(tmp_path) / ".state" / "anomalies.json").write_text("{broken", encoding="utf-8")
    shown = await _shown(await _open(gui, "shop"))
    assert "anomalies.json" in shown["state"]["error"]
    assert len(shown["leads"]) == 1


async def test_the_tab_limit_holds_while_a_scan_is_read(gui: _Gui, tmp_path: Path) -> None:
    _store(tmp_path)
    tabs = [await _open(gui, "shop") for _ in range(MAX_TABS + 2)]
    await _eventually(lambda: gui.runtime.web.tab_count == MAX_TABS)
    assert sorted(await asyncio.gather(*map(_is_refused, tabs))) == [False] * MAX_TABS + [True] * 2


async def _is_refused(tab: Any) -> bool:
    async with asyncio.timeout(5):
        while True:
            message = await tab.receive()
            if message.type is aiohttp.WSMsgType.CLOSE:
                assert message.data == 4429
                return True
            if json.loads(message.data)["type"] == "state":
                return False


def test_notes_stay_visible_when_their_file_becomes_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    _store(tmp_path)
    state = ReportState("shop")
    state.hydrate_from_run_dir()
    review = Review(lambda: state, lambda: None)
    review.save({"id": "scan", "status": "", "note": "kept", "revision": 0})
    next((tmp_path / "reviews").iterdir()).write_text("{broken", encoding="utf-8")
    with pytest.raises(RuntimeError, match="could not be read"):
        review.save({"id": "scan", "status": "", "note": "new", "revision": 1})
    assert [item["note"] for item in review.items()] == ["kept"]


def test_the_scan_uses_the_chosen_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    args = _args()
    vars(args).update(
        chosen_name="kunde-a", resume=None, non_interactive=True, user_explicit_instruction=None
    )
    args.targets_info = [
        {
            "type": "web_application",
            "original": "https://example.com",
            "details": {"target_url": "https://example.com"},
        }
    ]
    prepare_run(args)
    assert args.run_name.startswith("kunde-a_")
