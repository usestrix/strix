"""The small tiles of the start page: options that were only on the command line."""

from __future__ import annotations

import asyncio
import json
import stat
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.secrets_vault import get_vault
from strix.interface.web import options
from strix.interface.web.continue_run import continued_args
from strix.interface.web.options import secrets_from_page
from tests.test_web_continue import _stored
from tests.test_web_gui import _command, _eventually
from tests.test_web_setup import LAUNCH, _open, _own_environment, models, page


if TYPE_CHECKING:
    from tests.test_web_setup import _Models, _Start


__all__ = ["_own_environment", "models", "page"]
SECRET = "s3cret-" + "value-9"
TYPED = [{"name": "deploy_key", "value": SECRET}]


@pytest.fixture(autouse=True)
def _own_home(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setattr(Path, "home", lambda: home)


def _saved() -> list[Path]:
    return sorted((Path.home() / ".strix" / "secrets").glob("*"))


async def _launch(page: _Start, **fields: Any) -> dict[str, Any]:
    tab = await page.tab()
    if page.setup.snapshot()["verified"] is None:
        await page.connect(tab)
    return await _command(tab, "setup.launch", {**LAUNCH, **fields})


async def _failed(page: _Start, **fields: Any) -> str:
    assert (await _launch(page, **fields))["ok"]
    await _eventually(lambda: page.setup.phase == "idle")
    assert not page.scan.started.is_set()
    return str(page.setup.error)


async def test_every_option_reaches_the_scan(page: _Start, tmp_path: Path) -> None:
    (tmp_path / "words.txt").write_text("admin")
    answer = await _launch(
        page,
        rate_limit=5,
        report_language="de",
        cvss_version="3.1",
        check_plan="classic",
        fresh_rules=True,
        check_levels={"topics": "off"},
        skills=["vulnerabilities/idor"],
        files=["words.txt:lists/words.txt"],
        secrets=TYPED,
        brief=f"The key is {SECRET}",
    )
    assert answer["ok"], answer
    await asyncio.wait_for(page.scan.started.wait(), 5)
    record = json.loads(next(tmp_path.glob("amberowl_runs/*/run.json")).read_text())
    assert (record["rate_limit"], record["report_language"]) == (5.0, "German")
    assert (record["cvss_version"], page.runtime.scan_config["skills"]) == (
        "3.1",
        ["vulnerabilities/idor"],
    )
    assert record["workspace_files"] == [
        {
            "source_path": str((tmp_path / "words.txt").resolve()),
            "workspace_path": "/workspace/lists/words.txt",
        }
    ]
    assert record["fresh_rules"] is page.runtime.scan_config["fresh_rules"] is True
    assert record["all_ports"] is page.runtime.scan_config["all_ports"] is False
    assert record["check_levels"] == page.runtime.scan_config["check_levels"] == {"topics": "off"}
    assert record["check_plan"] == page.runtime.scan_config["check_plan"] == "classic"
    [file] = _saved()
    assert record["secret_specs"] == [f"deploy_key=file:{file}"]
    assert file.read_text() == SECRET
    if sys.platform != "win32":
        assert stat.S_IMODE(file.stat().st_mode) == 0o600
    assert get_vault().resolve("secret", "deploy_key") == SECRET
    assert record["user_instruction"] == "The key is {{secret:deploy_key}}"
    assert SECRET not in json.dumps(record)


async def test_a_continued_scan_finds_a_typed_secret(
    page: _Start,
    tmp_path: Path,
) -> None:
    assert (await _launch(page, secrets=TYPED))["ok"]
    await asyncio.wait_for(page.scan.started.wait(), 5)
    run_dir = next(tmp_path.glob("amberowl_runs/*/run.json")).parent
    record = json.loads((run_dir / "run.json").read_text())
    (run_dir / "run.json").write_text(json.dumps({**record, "status": "stopped"}))
    (run_dir / ".state").mkdir(exist_ok=True)
    (run_dir / ".state" / "agents.json").write_text("{}")
    get_vault().clear()
    continued_args(page.runtime.args, run_dir.name)
    assert get_vault().resolve("secret", "deploy_key") == SECRET


async def test_a_failed_start_leaves_no_secret_and_no_option_behind(
    page: _Start,
    tmp_path: Path,
) -> None:
    (tmp_path / "notes").write_text("x")
    bad = {"targets": ["not a target"], "secrets": TYPED, "files": ["notes"], "rate_limit": 3}
    assert "Invalid target" in await _failed(page, **bad)
    assert _saved() == []
    assert page.runtime.args.secret_specs == []
    # The next attempt has another name for it and leaves the rest out.
    assert (await _launch(page, secrets=[{"name": "other", "value": SECRET}]))["ok"]
    await asyncio.wait_for(page.scan.started.wait(), 5)
    args = page.runtime.args
    assert (args.rate_limit, args.workspace_files) == (None, [])
    assert "deploy_key" not in get_vault().names()
    assert len(_saved()) == 1


async def test_changes_only_reaches_the_scan(
    monkeypatch: pytest.MonkeyPatch,
    page: _Start,
    tmp_path: Path,
) -> None:
    # In a pull request, GitHub names what to compare with.
    for name in ("GITHUB_BASE_REF", "GITHUB_EVENT_PATH"):
        monkeypatch.delenv(name, raising=False)
    code = tmp_path / "code"
    code.mkdir()
    (tmp_path / "plain").mkdir()
    wish = {"scope_mode": "diff", "diff_base": "main"}
    for target in ("https://shop.example.com", str(tmp_path / "plain")):
        assert "git repository" in await _failed(page, targets=[target], **wish)

    def git(*command: str) -> None:
        name = ["-c", "user.name=a", "-c", "user.email=a@example.com"]
        subprocess.run(["git", *name, *command], cwd=code, check=True, capture_output=True)  # noqa: S603, S607

    git("init", "-b", "trunk")
    (code / "a.py").write_text("a = 1\n")
    git("add", ".")
    git("commit", "-m", "one")
    git("branch", "main")
    git("checkout", "-b", "work")
    (code / "b.py").write_text("b = 1\n")
    git("add", ".")
    git("commit", "-m", "two")
    unknown = await _failed(page, targets=[str(code)], scope_mode="diff", diff_base="")
    assert "Enter under Code changes" in unknown
    assert (await _launch(page, targets=[str(code)], **wish))["ok"]
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert page.runtime.args.diff_scope["active"]
    assert page.runtime.args.diff_scope["total_analyzable_files"] == 1


@pytest.mark.parametrize(
    "change",
    [
        {"rate_limit": 0},
        {"rate_limit": True},
        {"rate_limit": 5000},
        {"report_language": "<script>"},
        {"cvss_version": "2"},
        {"check_plan": "both"},
        {"fresh_rules": "yes"},
        {"check_levels": ["ports"]},
        {"check_levels": {"ports": "65535"}},
        {"check_levels": {"headers": "off"}},
        {"check_plan": "classic", "check_levels": {"ports": "all"}},
        {"skills": ["no_such_skill"]},
        {"skills": "idor"},
        {"files": ["/no/such/file"]},
        {"files": ["words.txt:../out"]},
        {"scope_mode": "everything"},
        {"scope_mode": "diff", "diff_base": "--output=x"},
        {"secrets": [{"name": "a b", "value": SECRET}]},
        {"secrets": [{"name": "a", "value": f" {SECRET}"}]},
        {"secrets": [{"name": "a", "value": SECRET}, {"name": "a", "value": "other"}]},
        {"secrets": [{"name": "a", "value": ""}]},
        {"secrets": [{"name": "a", "value": 5}]},
        {
            "secrets": [{"name": "admin.password", "value": SECRET}],
            "auth_profiles": [{"name": "admin", "username": "a", "password": "pass-word-1"}],
        },
    ],
)
async def test_what_cannot_be_used_is_refused(
    page: _Start,
    tmp_path: Path,
    change: dict[str, Any],
) -> None:
    (tmp_path / "words.txt").touch()
    answer = await _launch(page, **change)
    assert not answer["ok"]
    assert SECRET not in json.dumps(answer)
    assert page.setup.phase == "idle"
    assert _saved() == []


async def test_what_the_command_line_gave_is_shown_and_stays(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    models: _Models,
) -> None:
    given = "ab.txt" if sys.platform == "win32" else "a:b.txt"
    (tmp_path / given).write_text("a")
    (tmp_path / "more.txt").write_text("m")
    monkeypatch.setenv("GIVEN", SECRET)
    flags = {
        "--rate-limit": "9",
        "--report-language": "French",
        "--skills": "vulnerabilities/xss",
        "--workspace-file": f"{tmp_path / given}:a.txt",
        "--secret": "given=env:GIVEN",
        "--cvss-version": "3.1",
    }
    argv = [part for pair in flags.items() for part in pair]
    async with _open(monkeypatch, tmp_path, models, argv) as page:
        tab = await page.tab()
        shown = (await _command(tab, "setup.defaults", {}))["result"]["options"]
        assert (shown["rate_limit"], shown["report_language"]) == (9.0, "French")
        assert (shown["cvss_version"], shown["skills"]) == ("3.1", ["vulnerabilities/xss"])
        assert shown["given_files"] == [str((tmp_path / given).resolve())]
        assert shown["given_secrets"] == ["given"]
        assert SECRET not in json.dumps(shown)
        taken = await _launch(page, secrets=[{"name": "given", "value": "another-1"}])
        assert "already a secret named given" in taken["error"]["message"]
        assert get_vault().resolve("secret", "given") == SECRET
        # Clears what can be cleared, and adds to the rest.
        cleared = {"rate_limit": None, "report_language": "", "skills": []}
        assert (await _launch(page, files=["more.txt"], secrets=TYPED, **cleared))["ok"]
        await asyncio.wait_for(page.scan.started.wait(), 5)
        args = page.runtime.args
        assert (args.rate_limit, args.report_language, args.skills) == (None, None, [])
        assert [file["workspace_path"] for file in args.workspace_files] == [
            "/workspace/a.txt",
            "/workspace/more.txt",
        ]
        assert [spec.partition("=")[0] for spec in args.secret_specs] == ["given", "deploy_key"]


@pytest.mark.parametrize("consent", [True, False])
async def test_the_page_can_take_back_the_consent_to_scan_all_ports(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, models: _Models, consent: bool
) -> None:
    argv = ["--check-level", "ports=all", "--check-level", "paths=off"]
    async with _open(monkeypatch, tmp_path, models, argv) as page:
        tab = await page.tab()
        shown = (await _command(tab, "setup.defaults", {}))["result"]["options"]
        assert shown["check_levels"] == {"ports": "all", "paths": "off"}
        levels = shown["check_levels"] if consent else {"paths": "off"}
        assert (await _launch(page, scan_mode="quick", check_levels=levels))["ok"]
        await asyncio.wait_for(page.scan.started.wait(), 5)
        config = page.runtime.scan_config
        assert (config["all_ports"], config["check_levels"]) == (consent, {"paths": "off"})
        record = json.loads(next(tmp_path.glob("amberowl_runs/*/run.json")).read_text())
        assert (record["all_ports"], record["check_levels"]) == (consent, {"paths": "off"})
        # The next scan can have another target, so the consent ends here.
        page.runtime.close_run()
        following = page.runtime.following
        assert following is not None
        following.listener.close()
        assert following.options["check_levels"] == {"paths": "off"}
        assert "all_ports" not in following.options


def test_an_error_about_a_secret_never_repeats_it() -> None:
    for entry in ({"name": "a", "value": f"{SECRET} "}, {"value": SECRET}, SECRET):
        with pytest.raises(ValueError, match="Secret") as error:
            secrets_from_page([entry])
        assert SECRET not in str(error.value)


async def test_a_secret_in_a_field_that_is_stored_is_refused(page: _Start) -> None:
    for change in ({"targets": [f"https://a.example/?t={SECRET}"]}, {"name": SECRET}):
        answer = await _launch(page, secrets=TYPED, **change)
        assert "contains a secret" in answer["error"]["message"]
        assert SECRET not in json.dumps(answer)


async def test_nothing_of_a_failed_start_reaches_a_continued_scan(
    page: _Start,
    tmp_path: Path,
) -> None:
    wish = {"rate_limit": 1, "scope_mode": "diff", "diff_base": "main", "hard_scope": True}
    await _failed(page, targets=["not a target"], secrets=TYPED, **wish)
    _stored(tmp_path, rate_limit=None, hard_scope=False, scope_allow=[])
    tab = await page.tab()
    launch = {"connection": LAUNCH["connection"], "resume": "shop"}
    assert (await _command(tab, "setup.launch", launch))["ok"]
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert "deploy_key" not in get_vault().names()
    args = page.runtime.args
    assert (args.rate_limit, args.hard_scope) == (None, False)
    assert (args.scope_mode, args.diff_base) == ("auto", None)


async def test_the_limit_of_the_command_line_holds_for_a_continued_scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    models: _Models,
) -> None:
    async with _open(monkeypatch, tmp_path, models, ["--rate-limit", "9"]) as page:
        await _failed(page, targets=["not a target"], rate_limit=None)
        _stored(tmp_path, rate_limit=None)
        launch = {"connection": LAUNCH["connection"], "resume": "shop"}
        assert (await _command(await page.tab(), "setup.launch", launch))["ok"]
        await asyncio.wait_for(page.scan.started.wait(), 5)
        assert page.runtime.args.rate_limit == 9


def test_a_half_saved_set_of_secrets_is_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    write = options.write_secret_text

    def full(path: Path, text: str) -> None:
        if text == "second-value":
            raise OSError("disk full")
        write(path, text)

    monkeypatch.setattr(options, "write_secret_text", full)
    with pytest.raises(OSError, match="disk full"):
        options.save_secrets({"a": SECRET, "b": "second-value"})
    assert _saved() == []


async def test_a_screenshot_of_macos_can_be_given(page: _Start, tmp_path: Path) -> None:
    name = "Screenshot 10.00\u202fPM.png"
    (tmp_path / name).touch()
    assert (await _launch(page, files=[str(tmp_path / name)]))["ok"]
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert page.runtime.args.workspace_files[0]["workspace_path"] == f"/workspace/{name}"
