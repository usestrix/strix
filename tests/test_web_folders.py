"""Choose the folder of the scans on the start page."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from strix.core.secrets_vault import SecretVault, register_secret_specs
from strix.interface.cli_args import parse_arguments
from strix.interface.web import review as review_module
from strix.interface.web.folders import list_folders, usable_folder
from tests.test_web_continue import _stored
from tests.test_web_gui import _command, _until
from tests.test_web_past_runs import _shown, _store
from tests.test_web_setup import TESTED, _own_environment, models, page


if TYPE_CHECKING:
    from tests.test_web_setup import _Models, _Start

__all__ = ["_own_environment", "models", "page"]


@pytest.fixture(autouse=True)
def _own_place(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(review_module, "REVIEWS_DIR", tmp_path / "reviews")
    # Goes back to the folder of the test run afterwards.
    monkeypatch.chdir(tmp_path)


def test_only_folders_are_listed(tmp_path: Path) -> None:
    for name in ("b", "A", ".hidden"):
        (tmp_path / name).mkdir()
    (tmp_path / "file").touch()
    (tmp_path / "loop").symlink_to("loop")
    _store(tmp_path, "shop")
    found = list_folders(str(tmp_path))
    assert [folder["name"] for folder in found["folders"]] == ["A", "b"]
    assert (found["scans"], found["parent"]) == (1, str(tmp_path.resolve().parent))
    assert list_folders(Path(tmp_path.anchor).as_posix())["parent"] == ""


@pytest.mark.parametrize("path", ["relative", "/does/not/exist", "\0"])
def test_other_paths_are_refused(path: str) -> None:
    with pytest.raises(ValueError, match=r"whole path|no folder|cannot be opened"):
        list_folders(path)


@pytest.mark.parametrize("name", ["..", ".", "a/b", "../x", "a\\b", "a\nb", "C:x"])
def test_a_new_folder_is_only_a_name(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="must not contain"):
        usable_folder(str(tmp_path), name)
    assert list(tmp_path.iterdir()) == []


def test_an_existing_folder_is_not_created_again(tmp_path: Path) -> None:
    (tmp_path / "customer").mkdir()
    with pytest.raises(ValueError, match="already exists"):
        usable_folder(str(tmp_path), "customer")


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file permissions")
def test_a_folder_without_write_access_is_refused(tmp_path: Path) -> None:
    folder = tmp_path / "locked"
    folder.mkdir(mode=0o500)
    with pytest.raises(ValueError, match="not allowed"):
        usable_folder(str(folder), "")


async def test_the_page_moves_to_a_new_folder(page: _Start, tmp_path: Path) -> None:
    _store(tmp_path, "old")
    tab = await page.tab()
    await _shown(tab)
    answer = await _command(tab, "folder.open", {"path": str(tmp_path), "new_folder": "customer"})
    assert answer["ok"]
    folder = str((tmp_path / "customer").resolve())
    await _until(tab, lambda message: _folder_in(message) == folder)
    assert (await _command(tab, "runs.list", {}))["result"]["folder"] == folder
    assert (await _command(tab, "runs.list", {}))["result"]["runs"] == []
    # The scan is stored there.
    await page.connect(tab)
    launch = {"connection": TESTED, "targets": ["https://a.example"], "scan_mode": "quick"}
    assert (await _command(tab, "setup.launch", launch))["ok"]
    await page.scan.started.wait()
    assert (tmp_path / "customer" / "amberowl_runs").is_dir()
    # And from now on it stays.
    refused = await _command(tab, "folder.open", {"path": str(tmp_path)})
    assert "already started" in refused["error"]["message"]
    assert str(Path.cwd()) == folder


def _folder_in(message: dict[str, object]) -> object:
    payload = message.get("payload")
    state = payload.get("state") if isinstance(payload, dict) else None
    return state.get("working_dir") if isinstance(state, dict) else None


async def test_scans_of_the_same_name_in_two_folders_stay_apart(
    page: _Start, tmp_path: Path
) -> None:
    for folder in ("a", "b"):
        (tmp_path / folder).mkdir()
        run_dir = _store(tmp_path / folder, "shop")
        record = run_dir / "run.json"
        record.write_text(record.read_text().replace("2026-05-01", f"2026-05-0{ord(folder) - 95}"))
    past = page.runtime.web._past_runs
    os.chdir(tmp_path / "a")
    first = await past.open("shop")
    os.chdir(tmp_path / "b")
    second = await past.open("shop")
    assert first is not second
    for run, folder in ((first, "a"), (second, "b")):
        state = run.controller.report_state
        assert state is not None
        assert state.get_run_dir().parent.parent == (tmp_path / folder).resolve()
        past.close(run)
    assert past._open == {}


@pytest.mark.skipif(os.name == "nt", reason="the working directory cannot be removed there")
async def test_a_removed_folder_is_said(page: _Start, tmp_path: Path) -> None:
    gone = tmp_path / "gone"
    gone.mkdir()
    tab = await page.tab()
    assert (await _command(tab, "folder.open", {"path": str(gone)}))["ok"]
    await page.connect(tab)
    gone.rmdir()
    assert (await _command(tab, "runs.list", {}))["result"] == {
        "folder": "",
        "total": 0,
        "runs": [],
    }
    launch = {"connection": TESTED, "targets": ["https://a.example"], "scan_mode": "quick"}
    answer = await _command(tab, "setup.launch", launch)
    assert "no longer exists" in answer["error"]["message"]
    assert (await _command(tab, "folder.open", {"path": str(tmp_path)}))["ok"]


async def test_a_start_is_for_the_folder_that_was_shown(page: _Start, tmp_path: Path) -> None:
    for folder in ("a", "b"):
        (tmp_path / folder).mkdir()
        _stored(tmp_path / folder)
    first, second = await page.tab(), await page.tab()
    assert (await _command(first, "folder.open", {"path": str(tmp_path / "a")}))["ok"]
    shown = (await _command(first, "setup.stored_scan", {"name": "shop"}))["result"]
    assert (await _command(second, "folder.open", {"path": str(tmp_path / "b")}))["ok"]
    await page.connect(first)
    launch = {"connection": TESTED, "resume": "shop", "folder": shown["folder"]}
    answer = await _command(first, "setup.launch", launch)
    assert "changed the folder" in answer["error"]["message"]
    assert not page.scan.started.is_set()


async def test_the_folder_stays_while_a_step_runs(
    page: _Start, models: _Models, tmp_path: Path
) -> None:
    models.hold = asyncio.Event()
    tab = await page.tab()
    assert (await _command(tab, "setup.connect", {"model": "openai/m"}))["ok"]
    answer = await _command(tab, "folder.open", {"path": str(tmp_path)})
    assert "still running" in answer["error"]["message"]
    models.hold.set()


def test_the_file_of_a_secret_keeps_its_place(tmp_path: Path) -> None:
    (tmp_path / "key").write_text("value-of-the-key")
    specs = register_secret_specs(["API=file:key"], SecretVault())
    assert specs == [f"API=file:{Path.cwd() / 'key'}"]


def test_paths_from_the_environment_keep_their_place(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "skills").mkdir()
    (tmp_path / "mcp.json").write_text("{}")
    monkeypatch.setenv("STRIX_SKILLS_DIR", "skills")
    monkeypatch.setenv("STRIX_MCP_CONFIG", "mcp.json")
    parse_arguments(["--target", "https://a.example"])
    assert os.environ["STRIX_SKILLS_DIR"] == str(Path.cwd() / "skills")
    assert os.environ["STRIX_MCP_CONFIG"] == str(Path.cwd() / "mcp.json")
