"""Test accounts from the start page end up where --auth-profile puts them, and nowhere else."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.auth_profiles import load_auth_profiles
from strix.core.paths import runtime_state_dir
from strix.core.secrets_vault import get_vault
from strix.interface.cli_args import parse_arguments
from strix.interface.tui import runtime as session_module
from strix.interface.web.profiles import profiles_from_page, save_profiles
from tests.test_web_gui import _command, _eventually
from tests.test_web_setup import (  # noqa: F401 - fixtures
    LAUNCH,
    _open,
    _own_environment,
    models,
    page,
)


if TYPE_CHECKING:
    import argparse

    from tests.test_web_setup import _Models, _Start

PASSWORD = "correct-horse-" + "battery"
TOKEN = "Bearer abc." + "def.ghi"
ADMIN = {
    "name": "admin",
    "role": "administrator",
    "login_url": "http://localhost:3000/login",
    "username": "qa.admin@example.com",
    "password": PASSWORD,
    "totp_secret": "JBSWY3DPEHPK3PXP",
    "headers": "",
}
CLIENT = {
    "name": "client",
    "headers": f"Authorization: {TOKEN}\n\nX-Team: red",
    "cookies": "sid=a=b",
}


@pytest.fixture(autouse=True)
def _home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    return tmp_path / "home" / ".strix" / "auth-profiles"


def _files(folder: Path) -> list[Path]:
    return sorted(folder.iterdir()) if folder.exists() else []


def test_the_file_reads_back_as_typed(_home: Path) -> None:
    profiles = profiles_from_page([ADMIN, CLIENT])
    path = save_profiles(profiles)
    assert load_auth_profiles([path]) == profiles
    assert profiles[1].headers == {"Authorization": TOKEN, "X-Team": "red"}
    assert profiles[1].cookies == {"sid": "a=b"}
    if sys.platform != "win32":
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"name": " "}, "enter a name"),
        ({"name": "a b"}, "name must be"),
        ({"password": "", "totp_secret": ""}, "at least one credential"),
        ({"password": f"{PASSWORD}", "password_env": "X"}, "unknown field"),
        ({"headers": PASSWORD}, "headers, line 1"),
        ({"headers": f"A: {PASSWORD}\nA: {PASSWORD}"}, "twice"),
        ({"totp_secret": PASSWORD}, "not valid base32"),
        ({"session_check_url": f"ftp://{PASSWORD}"}, "must start with http"),
        ({"password": PASSWORD * 1000}, "too long"),
        ({"password": 5}, "not a text"),
        ({"password": f"{PASSWORD} "}, "starts or ends with a space"),
        ({"notes": f"use {PASSWORD}"}, "notes contains a secret"),
        ({"login_url": f"https://a.example/?p={PASSWORD}"}, "login_url contains a secret"),
    ],
)
def test_a_wrong_account_is_explained_without_its_secrets(
    change: dict[str, Any], reason: str
) -> None:
    with pytest.raises(ValueError, match=reason) as caught:
        profiles_from_page([{**ADMIN, **change}])
    assert PASSWORD not in str(caught.value)
    assert caught.value.__cause__ is None


async def test_accounts_reach_the_scan_the_vault_and_a_resumed_run(
    page: _Start,  # noqa: F811
    _home: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    tab = await page.tab()
    await page.connect(tab)
    launch = {**LAUNCH, "auth_profiles": [ADMIN, CLIENT], "brief": f"Log in with {PASSWORD}"}
    answer = await _command(tab, "setup.launch", launch)
    assert answer["ok"], answer
    await asyncio.wait_for(page.scan.started.wait(), 5)

    (saved,) = _files(_home)
    vault = get_vault()
    assert vault.resolve("secret", "admin.password") == PASSWORD
    assert vault.resolve("secret", "client.header.Authorization") == TOKEN
    config = page.runtime.scan_config
    assert [profile["name"] for profile in config["auth_profiles"]] == ["admin", "client"]
    # Inside the sandbox, localhost would be the sandbox itself.
    assert "localhost" not in config["auth_profiles"][0]["login_url"]
    assert "{{secret:admin.password}}" in page.runtime.args.user_instruction

    (run,) = Path("amberowl_runs").glob("*/")
    for text in (
        *(
            path.read_text(errors="replace")
            for path in run.rglob("*")
            if path.is_file() and path.suffix != ".lock"
        ),
        json.dumps(page.runtime.controller.snapshot(), default=str),
        caplog.text,
    ):
        assert PASSWORD not in text
        assert TOKEN not in text

    vault.clear()
    agents = runtime_state_dir(run) / "agents.json"
    agents.parent.mkdir(exist_ok=True)
    agents.write_text("{}")
    resumed = parse_arguments(["--resume", run.name])
    assert resumed.auth_profile_paths == [str(saved)]
    assert vault.resolve("secret", "admin.password") == PASSWORD


@pytest.mark.parametrize("ending", ["error", "quit"])
async def test_a_start_that_fails_leaves_no_file(
    page: _Start,  # noqa: F811
    _home: Path,
    monkeypatch: pytest.MonkeyPatch,
    ending: str,
) -> None:
    began = threading.Event()
    release = threading.Event()

    def fails(args: argparse.Namespace) -> None:
        assert [str(path) for path in _files(_home)] == args.auth_profile_paths
        began.set()
        if ending == "quit":
            release.wait(5)
        raise ValueError("cannot clone")

    monkeypatch.setattr(session_module, "prepare_run", fails)
    tab = await page.tab()
    await page.connect(tab)
    assert (await _command(tab, "setup.launch", {**LAUNCH, "auth_profiles": [ADMIN]}))["ok"]
    assert await asyncio.to_thread(began.wait, 5)
    if ending == "quit":
        await _command(tab, "app.quit", {})
        await asyncio.wait_for(page.task, 5)
        release.set()
    else:
        await _eventually(lambda: page.setup.phase == "idle")
        assert "cannot clone" in page.setup.error
    assert _files(_home) == []
    assert page.runtime.args.auth_profile_paths == []
    assert page.runtime.args.auth_profiles == []


async def test_accounts_join_the_ones_from_the_command_line(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    models: _Models,  # noqa: F811
) -> None:
    given = tmp_path / "given.yaml"
    given.write_text(f"name: user\nrole: customer\npassword: {PASSWORD}\n")
    async with _open(monkeypatch, tmp_path, models, ["--auth-profile", str(given)]) as page:  # noqa: F811
        tab = await page.tab()
        defaults = await _command(tab, "setup.defaults", {})
        assert defaults["result"]["given_profiles"] == [{"name": "user", "role": "customer"}]
        assert PASSWORD not in json.dumps(defaults)
        await page.connect(tab)
        for names in (["user"], ["admin", "admin"]):
            accounts = [{**ADMIN, "name": name} for name in names]
            answer = await _command(tab, "setup.launch", {**LAUNCH, "auth_profiles": accounts})
            assert "two test accounts" in answer["error"]["message"]
        assert (await _command(tab, "setup.launch", {**LAUNCH, "auth_profiles": [ADMIN]}))["ok"]
        await asyncio.wait_for(page.scan.started.wait(), 5)
        names = [profile["name"] for profile in page.runtime.scan_config["auth_profiles"]]
        assert names == ["user", "admin"]
        assert os.fspath(given) in page.runtime.args.auth_profile_paths[0]


def test_a_user_name_may_equal_the_password() -> None:
    profiles_from_page([{"name": "customer", "username": "customer", "password": "customer"}])


async def test_accounts_of_both_kinds_stay_within_the_limit_of_a_resumed_run(
    page: _Start,  # noqa: F811
) -> None:
    page.setup._given_options["auth_profiles"] = profiles_from_page(
        [{**ADMIN, "name": f"given{number}"} for number in range(20)]
    )
    tab = await page.tab()
    await page.connect(tab)
    answer = await _command(tab, "setup.launch", {**LAUNCH, "auth_profiles": [ADMIN]})
    assert "At most 20" in answer["error"]["message"]


async def test_a_renamed_account_leaves_no_old_placeholder(
    page: _Start,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fails(_args: argparse.Namespace) -> None:
        raise ValueError("cannot clone")

    monkeypatch.setattr(session_module, "prepare_run", fails)
    tab = await page.tab()
    await page.connect(tab)
    # Too long for the page, so it stays as the command line gave it.
    page.setup._given_brief = f"Log in with {PASSWORD}"
    for name in ("admin", "root"):
        launch = {**LAUNCH, "auth_profiles": [{**ADMIN, "name": name}], "brief": None}
        assert (await _command(tab, "setup.launch", launch))["ok"]
        await _eventually(lambda: page.setup.phase == "idle")
        assert page.runtime.controller.instruction == f"Log in with {{{{secret:{name}.password}}}}"
    assert get_vault().names() == ["root.password", "root.totp_seed"]
    assert get_vault().totp_names() == ["root"]
