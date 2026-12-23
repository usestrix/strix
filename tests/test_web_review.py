"""Notes, status and report downloads of the local web GUI."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from docx import Document
from pypdf import PdfReader

from strix.interface.web import client as web_client
from strix.interface.web import export as web_export
from strix.interface.web import folders
from strix.interface.web import review as web_review
from strix.interface.web.findings import with_details
from strix.report.html_report import render_html_report
from tests.test_web_gui import (
    _command,
    _eventually,
    _guard,
    _Gui,
    _show_pending,
    _until,
    gui,  # noqa: F401 - fixture
)


if TYPE_CHECKING:
    import aiohttp


@pytest.fixture(autouse=True)
def reviews_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    folder = tmp_path / "home" / "reviews"
    monkeypatch.setattr(web_review, "REVIEWS_DIR", folder)
    monkeypatch.setattr(folders, "_last_template_path", lambda: tmp_path / "last-template.json")
    return folder


def _add_finding(gui: _Gui, title: str = "SQL injection in search") -> str:  # noqa: F811
    state = gui.runtime.report_state
    assert state is not None
    return state.add_vulnerability_report(
        title=title,
        severity="high",
        description="The **q** parameter reaches the query.",
        counterevidence="The login form is safe.",
        confidence="high",
        cvss=8.8,
        endpoint="/search",
    )


def _note(item_id: str, revision: int = 0, note: str = "check again", status: str = "") -> Any:
    return {"id": item_id, "status": status, "note": note, "revision": revision}


async def _reviews(tab: aiohttp.ClientWebSocketResponse, item_id: str) -> dict[str, Any]:
    def items(message: dict[str, Any]) -> list[dict[str, Any]]:
        body = message["payload"]
        if body.get("collection") != "reviews":
            return []
        return [*body.get("items", []), *(o["item"] for o in body.get("operations", []))]

    message = await _until(tab, lambda m: any(i["id"] == item_id for i in items(m)))
    return next(item for item in items(message) if item["id"] == item_id)


async def _download(gui: _Gui, url: str) -> tuple[int, bytes, Any]:  # noqa: F811
    async with gui.http.get(gui.base + url) as response:
        return response.status, await response.read(), response.headers


# --- notes and status ----------------------------------------------------------


async def test_a_note_reaches_other_tabs_and_survives_a_restart(
    gui: _Gui,  # noqa: F811
    reviews_dir: Path,
) -> None:
    finding = _add_finding(gui)
    tab, other = await gui.tab(), await gui.tab()
    answer = await _command(tab, "review.save", _note(finding, status="confirmed"))
    assert answer["result"] == {**_note(finding, status="confirmed"), "revision": 1}
    assert (await _reviews(other, finding))["note"] == "check again"

    (stored,) = reviews_dir.iterdir()
    if sys.platform != "win32":
        assert stored.stat().st_mode & 0o077 == 0
        assert reviews_dir.stat().st_mode & 0o077 == 0
    again = web_review.Review(lambda: gui.runtime.report_state, lambda: None)
    assert again.items() == [{**_note(finding, status="confirmed"), "revision": 1}]


async def test_a_note_keeps_its_lines(gui: _Gui) -> None:  # noqa: F811
    tab = await gui.tab()
    text = "- first\n\n\t- second\n<b>&amp;"
    assert (await _command(tab, "review.save", _note("scan", note=text)))["result"]["note"] == text
    assert (await _reviews(tab, "scan"))["note"] == text


async def test_notes_stay_out_of_the_run_folder(gui: _Gui) -> None:  # noqa: F811
    """It can lie inside a source tree that the agents have mounted."""
    finding = _add_finding(gui)
    await _command(await gui.tab(), "review.save", _note(finding, note="private-remark"))
    state = gui.runtime.report_state
    assert state is not None
    state.save_run_data()
    files = [path for path in state.get_run_dir().rglob("*") if path.is_file()]
    assert files
    assert not [path for path in files if b"private-remark" in path.read_bytes()]


async def test_a_tab_cannot_overwrite_what_another_one_saved(gui: _Gui) -> None:  # noqa: F811
    tab, other = await gui.tab(), await gui.tab()
    assert (await _command(tab, "review.save", _note("scan", note="first")))["ok"]
    refused = await _command(other, "review.save", _note("scan", note="second"))
    assert "another tab" in refused["error"]["message"]
    assert (await _command(other, "review.save", _note("scan", 1, "second")))["ok"]


@pytest.mark.parametrize(
    "change",
    [
        {"id": "vuln-9999"},
        {"id": 5},
        {"status": "great"},
        {"status": None},
        {"note": None},
        {"note": "x" * (web_review.MAX_NOTE_CHARS + 1)},
        {"revision": None},
    ],
)
async def test_a_bad_note_is_refused(
    gui: _Gui,  # noqa: F811
    reviews_dir: Path,
    change: dict[str, Any],
) -> None:
    answer = await _command(await gui.tab(), "review.save", {**_note("scan"), **change})
    assert not answer["ok"]
    assert not reviews_dir.exists()


async def test_a_note_that_could_not_be_written_is_not_shown_as_saved(
    gui: _Gui,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def full(_path: Path, _text: str) -> None:
        raise OSError("disk full")

    tab = await gui.tab()
    with monkeypatch.context() as patch:
        patch.setattr(web_review, "write_secret_text", full)
        answer = await _command(tab, "review.save", _note("scan"))
        assert "disk full" in answer["error"]["message"]
    assert (await _command(tab, "review.save", _note("scan")))["result"]["revision"] == 1


@pytest.mark.parametrize(
    "damaged", ["not json", "[]", '{"version": 2, "items": []}', '{"version": 1, "items": [{}]}']
)
async def test_a_damaged_file_is_reported_and_left_alone(
    gui: _Gui,  # noqa: F811
    reviews_dir: Path,
    damaged: str,
) -> None:
    tab = await gui.tab()
    await _command(tab, "review.save", _note("scan"))
    (stored,) = reviews_dir.iterdir()
    stored.write_text(damaged, encoding="utf-8")

    review = web_review.Review(lambda: gui.runtime.report_state, lambda: None)
    assert review.items() == []
    assert str(stored) in review.problem
    with pytest.raises(RuntimeError, match="could not be read"):
        review.save(_note("scan"))
    assert stored.read_text(encoding="utf-8") == damaged


async def test_a_new_run_with_an_old_name_starts_without_notes(gui: _Gui) -> None:  # noqa: F811
    await _command(await gui.tab(), "review.save", _note("scan"))
    state = gui.runtime.report_state
    assert state is not None
    state.run_record["start_time"] = "2031-01-01T00:00:00+00:00"
    assert web_review.Review(lambda: state, lambda: None).items() == []


# --- what a finding shows ------------------------------------------------------


async def test_a_finding_arrives_with_the_facts_of_the_report(gui: _Gui) -> None:  # noqa: F811
    finding = _add_finding(gui)
    message = await _until(
        await gui.tab(),
        lambda m: (
            m["payload"].get("collection") == "vulnerabilities" and bool(m["payload"].get("items"))
        ),
    )
    (item,) = message["payload"]["items"]
    facts = dict(item["facts"])
    assert item["id"] == finding
    assert facts["Endpoint"] == "/search"
    assert facts["Confidence"] == "High"
    assert item["counterevidence"] == "The login form is safe."


def test_a_finding_with_damaged_details_is_still_shown() -> None:
    shown = with_details({"id": "vuln-0001", "title": "T", "dependency_metadata": "broken"})
    assert shown["title"] == "T"
    assert shown["details_missing"] is True


# --- reports -------------------------------------------------------------------


async def test_notes_are_only_in_a_report_that_asks_for_them(gui: _Gui) -> None:  # noqa: F811
    finding = _add_finding(gui)
    tab = await gui.tab()
    await _command(tab, "review.save", _note(finding, note="seen <b>by hand</b>", status="fixed"))
    await _command(tab, "review.save", _note("scan", note="ask the owner"))

    plain = (await _command(tab, "report.export", {"format": "html"}))["result"]
    _, body, headers = await _download(gui, plain["url"])
    assert b"SQL injection in search" in body
    assert b"by hand" not in body
    assert b"ask the owner" not in body
    assert headers["Content-Disposition"].startswith("attachment;")
    assert headers["Content-Type"] == "application/octet-stream"

    full = await _command(tab, "report.export", {"format": "html", "include_notes": True})
    _, body, _ = await _download(gui, full["result"]["url"])
    assert b"seen &lt;b&gt;by hand&lt;/b&gt;" in body
    assert b"<strong>Status:</strong> Fixed" in body
    assert b"ask the owner" in body


@pytest.mark.parametrize("encrypt", [True, False])
async def test_a_pdf_is_encrypted_unless_turned_off(gui: _Gui, encrypt: bool) -> None:  # noqa: F811
    finding = _add_finding(gui)
    tab = await gui.tab()
    await _command(tab, "review.save", _note(finding, note="handwritten"))
    answer = await _command(
        tab, "report.export", {"format": "pdf", "encrypt": encrypt, "include_notes": True}
    )
    _, body, _ = await _download(gui, answer["result"]["url"])
    reader = PdfReader(BytesIO(body))
    assert reader.is_encrypted is encrypt
    assert bool(answer["result"]["password"]) is encrypt
    if encrypt:
        assert reader.decrypt(answer["result"]["password"])
    assert "handwritten" in "".join(page.extract_text() for page in reader.pages)


async def test_a_word_template_gets_the_notes(gui: _Gui, tmp_path: Path) -> None:  # noqa: F811
    finding = _add_finding(gui)
    template = tmp_path / "template.docx"
    document = Document()
    document.add_paragraph(
        "{{ notes }}|{% for f in findings %}{{ f.title }}: {{ f.notes }}{% endfor %}"
    )
    document.save(str(template))
    tab = await gui.tab()
    await _command(tab, "review.save", _note(finding, note="handwritten"))
    request = {"format": "docx", "template": str(template), "include_notes": True}
    answer = await _command(tab, "report.export", request)
    _, body, _ = await _download(gui, answer["result"]["url"])
    text = Document(BytesIO(body)).paragraphs[0].text
    assert text == "|SQL injection in search: handwritten"
    assert answer["result"]["warnings"] == []


async def test_a_word_template_is_chosen_and_found_again(
    gui: _Gui,  # noqa: F811
    tmp_path: Path,
) -> None:
    _add_finding(gui)
    folder = tmp_path / "templates"
    (folder / "old").mkdir(parents=True)
    (folder / ".hidden.docx").touch()
    (folder / "~$report.docx").touch()
    (folder / "notes.txt").touch()
    (folder / "folder.docx").mkdir()
    document = Document()
    document.add_paragraph("{{ no_such_field }}")
    for name in ("b.DOCX", "A.docx"):
        document.save(str(folder / name))
    tab = await gui.tab()
    listed = (await _command(tab, "report.templates", {"path": str(folder)}))["result"]
    assert [entry["name"] for entry in listed["templates"]] == ["A.docx", "b.DOCX"]
    assert [entry["name"] for entry in listed["folders"]] == ["folder.docx", "old"]
    assert listed["last"] == ""

    chosen = listed["templates"][0]["path"]
    built = await _command(tab, "report.export", {"format": "docx", "template": chosen})
    assert "no_such_field" in " ".join(built["result"]["warnings"])

    again = (await _command(tab, "report.templates", {"path": ""}))["result"]
    assert again["last"] == chosen
    assert again["folder"] == str(folder.resolve())
    Path(chosen).unlink()
    assert (await _command(tab, "report.templates", {"path": ""}))["result"]["last"] == ""


def test_a_template_behind_a_link_is_remembered_by_the_link(tmp_path: Path) -> None:
    target, link = tmp_path / "v3.docx", tmp_path / "current.docx"
    target.touch()
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("links are not allowed here")
    folders.remember_template(link)
    assert folders.last_template() == str(link)


async def test_an_approval_does_not_wait_for_a_slow_folder(
    gui: _Gui,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started, release = threading.Event(), threading.Event()

    def slow(_path: str) -> dict[str, Any]:
        started.set()
        release.wait(5)
        return {}

    monkeypatch.setattr(web_client, "list_templates", slow)
    decisions = _show_pending(monkeypatch, _guard(gui))
    tab = await gui.tab()
    message = {"version": 3, "type": "report.templates", "request_id": "slow", "payload": {}}
    try:
        await tab.send_json(message)
        await _eventually(started.is_set)
        await _command(tab, "approval.decide", {"approval_id": "a1", "approved": True})
        assert decisions == [True]
        assert not release.is_set()
    finally:
        release.set()
    finished = await _until(tab, lambda answer: answer.get("request_id") == "slow")
    assert finished["payload"]["ok"]


@pytest.mark.parametrize("path", [7, "x" * 5000, "relative", "/no/such/folder"])
async def test_a_folder_of_templates_that_cannot_be_read_says_why(
    gui: _Gui,  # noqa: F811
    path: object,
) -> None:
    answer = await _command(await gui.tab(), "report.templates", {"path": path})
    assert answer["error"]["message"]


@pytest.mark.parametrize("content", ["{", "[]", '{"template": 7}'])
def test_a_broken_note_of_the_last_template_is_ignored(content: str) -> None:
    folders._last_template_path().write_text(content, encoding="utf-8")
    assert folders.last_template() == ""


@pytest.mark.parametrize(
    ("request_", "message"),
    [
        ({"format": "exe"}, "format"),
        ({"format": "docx"}, "template"),
        ({"format": "docx", "template": "/missing.docx"}, "no file"),
    ],
)
async def test_an_impossible_report_says_why(
    gui: _Gui,  # noqa: F811
    request_: dict[str, Any],
    message: str,
) -> None:
    answer = await _command(await gui.tab(), "report.export", request_)
    assert message in answer["error"]["message"]


@pytest.mark.parametrize("kind", ["html", "pdf"])
async def test_unreadable_findings_never_become_an_empty_report(
    gui: _Gui,  # noqa: F811
    kind: str,
) -> None:
    _add_finding(gui)
    state = gui.runtime.report_state
    assert state is not None
    (state.get_run_dir() / "vulnerabilities.json").write_text("{", encoding="utf-8")
    answer = await _command(await gui.tab(), "report.export", {"format": kind})
    assert "vulnerabilities.json" in answer["error"]["message"]


async def test_a_download_needs_its_ticket_and_expires(
    gui: _Gui,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(web_export, "KEEP_SECONDS", 0.2)
    answer = await _command(await gui.tab(), "report.export", {"format": "html"})
    url = answer["result"]["url"]
    assert (await _download(gui, "/report/wrong"))[0] == 404
    assert (await _download(gui, url))[0] == 200
    async with gui.http.get(gui.base + url, headers={"Host": "evil.example"}) as response:
        assert response.status == 403
    await asyncio.sleep(0.3)
    assert (await _download(gui, url))[0] == 404


async def test_an_approval_does_not_wait_for_a_report(
    gui: _Gui,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started, release = threading.Event(), threading.Event()

    def slow(*_args: object) -> tuple[bytes, list[str], list[str]]:
        started.set()
        release.wait(5)
        return b"done", [], []

    monkeypatch.setattr(web_export, "_render", slow)
    decisions = _show_pending(monkeypatch, _guard(gui))
    tab = await gui.tab()
    try:
        await tab.send_json(
            {
                "version": 3,
                "type": "report.export",
                "request_id": "slow",
                "payload": {"format": "html"},
            }
        )
        await _eventually(started.is_set)
        answer = await _command(tab, "approval.decide", {"approval_id": "a1", "approved": True})
        assert answer["ok"]
        assert decisions == [True]
        busy = await _command(await gui.tab(), "report.export", {"format": "html"})
        assert "being built" in busy["error"]["message"]
    finally:
        release.set()
    finished = await _until(tab, lambda message: message.get("request_id") == "slow")
    assert finished["payload"]["ok"]


async def test_the_command_line_report_has_no_notes(gui: _Gui) -> None:  # noqa: F811
    finding = _add_finding(gui)
    await _command(await gui.tab(), "review.save", _note(finding, note="private-remark"))
    state = gui.runtime.report_state
    assert state is not None
    assert "private-remark" not in render_html_report(state.get_run_dir())
    assert json.loads((state.get_run_dir() / "vulnerabilities.json").read_text(encoding="utf-8"))


async def test_a_note_on_a_withdrawn_finding_is_not_lost(gui: _Gui) -> None:  # noqa: F811
    finding = _add_finding(gui)
    tab = await gui.tab()
    await _command(tab, "review.save", _note(finding, note="was real for me"))
    state = gui.runtime.report_state
    assert state is not None
    state.delete_vulnerability_report(finding, delete_reason="duplicate")
    answer = await _command(tab, "report.export", {"format": "html", "include_notes": True})
    _, body, _ = await _download(gui, answer["result"]["url"])
    assert b"was real for me" in body
    assert f"{finding} (no longer a finding)".encode() in body


async def test_the_page_learns_of_ctrl_c_before_the_sandbox_is_gone(gui: _Gui) -> None:  # noqa: F811
    tab = await gui.tab()
    await _until(tab, lambda message: message["type"] == "state")
    gui.task.cancel()
    await _until(tab, lambda m: m["type"] == "state" and m["payload"]["state"]["stopping"])
    assert not gui.scan.torn_down


async def test_the_tab_icon_is_served(gui: _Gui) -> None:  # noqa: F811
    status, body, headers = await _download(gui, "/icon.png")
    assert status == 200
    assert headers["Content-Type"] == "image/png"
    assert body.startswith(b"\x89PNG")
