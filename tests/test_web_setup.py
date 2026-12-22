"""The start page of the web GUI: what it accepts, where a key may go, how it starts and stops."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import aiohttp
import pytest
from aiohttp import web

from strix.config import codex, loader
from strix.core.secrets_vault import get_vault
from strix.interface import utils
from strix.interface.cli_args import parse_arguments
from strix.interface.scan_setup import PREFLIGHT_QUESTION
from strix.interface.tui import runtime as session_module
from strix.interface.web import model_check
from strix.interface.web import setup as web_setup
from strix.interface.web.connection import (
    Connection,
    adopt,
    connection_env,
    forget,
    with_known_key,
    without_credentials,
)
from strix.interface.web.runtime import WebRuntime
from strix.interface.web.server import bind_loopback
from tests.test_web_gui import _command, _eventually, _Gui, _Scan, _until


if TYPE_CHECKING:
    import argparse
    from collections.abc import AsyncIterator, Iterator, Mapping


KEY = "key-" + "a1b2c3d4"
TESTED = {"model": "openai/gpt-5.4", "api_base": "", "aws_profile": "", "aws_region": ""}
LAUNCH = {
    "connection": TESTED,
    "targets": ["https://shop.example.com"],
    "scan_mode": "quick",
    "brief": "Test the shop",
}
BEDROCK = {"model": "bedrock/", "aws_profile": "pentest"}
OFFER = [{"id": "bedrock/eu.vendor.model-v1:0", "name": "EU Vendor Model", "tools": True}]


@pytest.fixture(autouse=True)
def _own_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """No test may read or write the real settings, and each starts without a model."""
    before = dict(os.environ)
    get_vault().clear()
    for name in list(os.environ):
        if name.startswith(("STRIX_LLM", "LLM_", "OPENAI_", "AWS_")):
            del os.environ[name]
    os.environ["AWS_CONFIG_FILE"] = str(tmp_path / "aws-config")
    monkeypatch.setattr(codex, "read_record", lambda: None)
    monkeypatch.setattr(loader, "_DEFAULT_PATH", tmp_path / "cli-config.json")
    monkeypatch.setattr(loader, "_override", None)
    monkeypatch.setattr(loader, "_cached", None)
    yield
    os.environ.clear()
    os.environ.update(before)
    get_vault().clear()
    loader.reload_settings()


class _Models:
    """Stands in for the child processes that use a connection."""

    def __init__(self) -> None:
        self.tried: list[dict[str, str]] = []
        self.error = ""
        self.hold: asyncio.Event | None = None
        self.ready = False

    def warm(self) -> None:
        self.ready = True

    def close(self) -> None:
        self.ready = False

    async def ask(self, environment: Mapping[str, str]) -> dict[str, Any]:
        self.tried.append(dict(environment))
        if self.hold is not None:
            await self.hold.wait()
        return {"error": self.error} if self.error else {"answer": "OK", "seconds": 0.4}

    async def bedrock_models(self, environment: Mapping[str, str]) -> dict[str, Any]:
        result = await self.ask(environment)
        return result if self.error else {"aws_region": "eu-central-1", "models": OFFER}


class _Start(_Gui):
    models: _Models

    @property
    def setup(self) -> web_setup.ScanSetup:
        assert self.runtime.setup is not None
        return self.runtime.setup

    async def connect(self, tab: aiohttp.ClientWebSocketResponse, **fields: str) -> None:
        answer = await _command(tab, "setup.connect", {"model": "openai/gpt-5.4", **fields})
        assert answer["ok"], answer
        await _eventually(lambda: self.setup.phase == "idle")


@pytest.fixture
async def models(monkeypatch: pytest.MonkeyPatch) -> _Models:
    models = _Models()
    monkeypatch.setattr(web_setup, "ModelChecker", lambda _startup: models)
    return models


@contextlib.asynccontextmanager
async def _open(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, models: _Models, argv: list[str]
) -> AsyncIterator[_Start]:
    monkeypatch.chdir(tmp_path)
    scan = _Scan()
    monkeypatch.setattr(session_module, "run_strix_scan", scan)
    monkeypatch.setattr(session_module, "telemetry_start", lambda _args: None)
    monkeypatch.setattr(session_module, "report_error", lambda *_args, **_kwargs: None)
    runtime = WebRuntime(parse_arguments(argv), bind_loopback(0), open_browser=False)
    async with aiohttp.ClientSession() as http:
        page = _Start(runtime, scan, http)
        page.models = models
        await _eventually(lambda: runtime.web._site is not None)
        yield page
        page.task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await page.task


@pytest.fixture
async def page(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, models: _Models
) -> AsyncIterator[_Start]:
    async with _open(monkeypatch, tmp_path, models, []) as opened:
        yield opened


# --- the whole way -------------------------------------------------------------


async def test_from_an_empty_page_to_a_running_scan(page: _Start) -> None:
    tab = await page.tab()
    await page.connect(tab, api_key=KEY)
    answer = await _command(
        tab,
        "setup.launch",
        {
            **LAUNCH,
            "max_budget_usd": 12.5,
            "hard_scope": True,
            "scope_allow": ["api.example.com"],
            "scope_passage": ["login.example.com"],
        },
    )
    assert answer["ok"], answer
    state = await _until(
        tab, lambda message: message["payload"].get("state", {}).get("scan_state") == "running"
    )
    assert "setup" not in state["payload"]["state"]
    await asyncio.wait_for(page.scan.started.wait(), 5)

    args = page.runtime.args
    assert args.targets_info[0]["details"]["target_url"] == "https://shop.example.com"
    assert (args.scan_mode, args.max_budget_usd) == ("quick", 12.5)
    assert args.user_instruction == "Test the shop"
    scope = page.runtime.scan_config["hard_scope"]
    assert scope["allow"] == ["shop.example.com", "api.example.com"]
    assert scope["passage"] == ["login.example.com"]
    assert loader.load_settings().llm.model == "openai/gpt-5.4"
    assert loader.load_settings().llm.api_key == KEY
    # Only the start page may change these, and it is gone now.
    assert not (await _command(tab, "setup.launch", LAUNCH))["ok"]


async def test_the_key_never_comes_back_to_a_page(page: _Start) -> None:
    tab = await page.tab()
    seen: list[str] = []
    receive = tab.receive_str

    async def record() -> str:
        seen.append(await receive())
        return seen[-1]

    tab.receive_str = record  # type: ignore[method-assign]
    await page.connect(tab, api_key=KEY)
    defaults = await _command(tab, "setup.defaults", {})
    assert defaults["ok"]
    assert page.setup.snapshot()["has_key"] is True
    assert seen
    assert all(KEY not in frame for frame in seen)
    assert KEY not in repr(page.setup._known)


async def test_command_line_flags_fill_the_page(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, models: _Models
) -> None:
    argv = ["--hard-scope", "--scope-allow", "api.example.com", "--instruction", "x" * 20_000]
    async with _open(monkeypatch, tmp_path, models, [*argv, "--max-budget", "7"]) as page:
        tab = await page.tab()
        defaults = (await _command(tab, "setup.defaults", {}))["result"]
        assert defaults["hard_scope"] is True
        assert defaults["scope_allow"] == ["api.example.com"]
        assert defaults["max_budget_usd"] == 7
        assert (defaults["brief"], defaults["long_brief"]) == ("", 20_000)
        await page.connect(tab)
        await _command(tab, "setup.launch", {**LAUNCH, "brief": None})
        await asyncio.wait_for(page.scan.started.wait(), 5)
        assert page.runtime.args.user_instruction == "x" * 20_000


async def test_the_model_from_the_shell_is_tried_at_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, models: _Models
) -> None:
    os.environ["STRIX_LLM"] = "openai/gpt-5.4"
    async with _open(monkeypatch, tmp_path, models, []) as page:
        await _eventually(lambda: page.setup.snapshot()["verified"] is not None)
        assert [tried["STRIX_LLM"] for tried in models.tried] == ["openai/gpt-5.4"]


async def test_a_known_secret_in_the_brief_is_masked(page: _Start) -> None:
    get_vault().register("shop.password", "hunter2-hunter2")
    tab = await page.tab()
    await page.connect(tab)
    await _command(tab, "setup.launch", {**LAUNCH, "brief": "Log in with hunter2-hunter2"})
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert "hunter2" not in page.runtime.args.user_instruction


# --- what is refused -------------------------------------------------------------


async def test_nothing_starts_without_a_tested_model(page: _Start) -> None:
    tab = await page.tab()
    assert "model" in (await _command(tab, "setup.launch", LAUNCH))["error"]["message"]
    await page.connect(tab)
    page.models.error = "401 wrong key"
    await page.connect(tab)
    assert page.setup.error == "401 wrong key"
    assert not (await _command(tab, "setup.launch", LAUNCH))["ok"]
    assert not page.scan.started.is_set()


@pytest.mark.parametrize(
    "change",
    [
        {"targets": []},
        {"targets": "https://shop.example.com"},
        {"targets": ["https://a.example\nhttps://b.example"]},
        {"scan_mode": "reckless"},
        {"max_budget_usd": 0},
        {"max_budget_usd": True},
        {"max_budget_usd": "5"},
        {"hard_scope": "yes"},
        {"hard_scope": True, "scope_allow": ["*"]},
        {"brief": "x" * 40_001},
    ],
)
async def test_a_bad_form_changes_nothing(page: _Start, change: dict[str, Any]) -> None:
    tab = await page.tab()
    await page.connect(tab)
    before = (list(page.runtime.controller.targets), page.runtime.args.hard_scope)
    assert not (await _command(tab, "setup.launch", {**LAUNCH, **change}))["ok"]
    assert (page.runtime.controller.targets, page.runtime.args.hard_scope) == before
    assert page.setup.phase == "idle"


@pytest.mark.parametrize(
    "fields",
    [
        {"model": ""},
        {"model": "openai/gpt 5"},
        {"api_key": "two words"},
        {"api_base": "file:///etc/passwd"},
        {"api_base": "localhost:11434"},
        {"aws_profile": "a\nb"},
        {"aws_region": "eu-central-1/../x"},
    ],
)
async def test_a_bad_connection_is_not_tried(page: _Start, fields: dict[str, str]) -> None:
    tab = await page.tab()
    answer = await _command(tab, "setup.connect", {"model": "openai/gpt-5.4", **fields})
    assert not answer["ok"]
    assert page.models.tried == []


async def test_a_bad_target_can_be_corrected(page: _Start) -> None:
    tab = await page.tab()
    await page.connect(tab)
    await _command(tab, "setup.launch", {**LAUNCH, "targets": ["not a target"]})
    await _eventually(lambda: page.setup.phase == "idle")
    assert "Invalid target" in page.setup.error
    assert page.runtime.controller.setup_mode
    await _command(tab, "setup.launch", LAUNCH)
    await asyncio.wait_for(page.scan.started.wait(), 5)


async def test_a_failed_start_is_shown_at_its_step_and_keeps_the_given_brief(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, models: _Models
) -> None:
    given = "x" * 20_000
    async with _open(monkeypatch, tmp_path, models, ["--instruction", given]) as page:
        tab = await page.tab()
        await page.connect(tab)
        await _command(tab, "setup.launch", {**LAUNCH, "targets": ["not a target"]})
        await _eventually(lambda: page.setup.phase == "idle")
        assert page.setup.snapshot()["failed_step"] == "launching"
        await _command(tab, "setup.launch", {**LAUNCH, "brief": None})
        await asyncio.wait_for(page.scan.started.wait(), 5)
        assert page.runtime.args.user_instruction == given


async def test_a_typed_name_reaches_the_scan_and_an_unusable_one_is_refused(page: _Start) -> None:
    tab = await page.tab()
    await page.connect(tab)
    refused = await _command(tab, "setup.launch", {**LAUNCH, "name": "..."})
    assert "letter or a digit" in refused["error"]["message"]
    await _command(tab, "setup.launch", {**LAUNCH, "name": "Kunde A"})
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert page.runtime.args.chosen_name == "kunde-a"


async def _sign_out(
    page: _Start, tab: aiohttp.ClientWebSocketResponse, service: str, profile: str = ""
) -> dict[str, Any]:
    answer = await _command(tab, "setup.sign_out", {"service": service, "aws_profile": profile})
    assert answer["ok"], answer
    await _eventually(lambda: page.setup.phase == "idle")
    return page.setup.snapshot()


async def test_a_forgotten_connection_is_gone_everywhere(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, models: _Models
) -> None:
    saved = {
        "STRIX_LLM": "openai/gpt-5.4",
        "LLM_API_KEY": KEY,
        "LLM_EXTRA_HEADERS": '{"x-gateway": "secret"}',
        "STRIX_REASONING_EFFORT": "high",
    }
    config = tmp_path / "cli-config.json"
    config.write_text(json.dumps({"env": saved}))
    monkeypatch.setenv("OPENAI_API_KEY", KEY)
    async with _open(monkeypatch, tmp_path, models, []) as page:
        tab = await page.tab()
        await _eventually(lambda: page.setup.snapshot()["verified"] is not None)
        state = await _sign_out(page, tab, "key")
        assert (state["verified"], state["test"], state["has_key"]) == (None, None, False)
        assert "return with the next start" in state["signed_out"]
        assert json.loads(config.read_text()) == {"env": {"STRIX_REASONING_EFFORT": "high"}}
        defaults = (await _command(tab, "setup.defaults", {}))["result"]
        assert defaults["model"] == ""
        assert not (await _command(tab, "setup.launch", LAUNCH))["ok"]

        # A blank key is not filled in again, and another one can be used.
        await page.connect(tab)
        assert KEY not in models.tried[-1].values()
        await page.connect(tab, api_key="sk-another")
        assert (await _command(tab, "setup.launch", LAUNCH))["ok"]
        await asyncio.wait_for(page.scan.started.wait(), 5)
        assert loader.load_settings().llm.api_key == "sk-another"
        assert "OPENAI_API_KEY" not in os.environ


def test_forgetting_keeps_what_belongs_to_something_else(monkeypatch: pytest.MonkeyPatch) -> None:
    startup = {
        "POSTMAN_API_KEY": "postman",
        "STRIX_DEDUPE_MODEL": "anthropic/small",
        "ANTHROPIC_API_KEY": "for the side model",
        "OPENROUTER_API_KEY": "main",
        "AWS_PROFILE": "pentest",
    }
    for name, value in startup.items():
        monkeypatch.setenv(name, value)
    # Set by the page for a start that failed, so the shell has no part in it.
    monkeypatch.setenv("LLM_API_KEY", KEY)
    loader.reload_settings()
    assert forget(startup) is True
    assert startup.keys() == {
        "POSTMAN_API_KEY",
        "STRIX_DEDUPE_MODEL",
        "ANTHROPIC_API_KEY",
        "AWS_PROFILE",
    }
    assert startup.items() <= dict(os.environ).items()
    assert not {"LLM_API_KEY", "OPENROUTER_API_KEY"} & os.environ.keys()

    monkeypatch.setenv("LLM_API_KEY", KEY)
    assert forget(startup) is False


async def test_a_key_is_not_used_again_if_it_could_not_be_removed(
    monkeypatch: pytest.MonkeyPatch, page: _Start
) -> None:
    def denied(_startup: Any) -> bool:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(web_setup, "forget", denied)
    tab = await page.tab()
    await page.connect(tab, api_key=KEY)
    state = await _sign_out(page, tab, "key")
    assert "Permission denied" in state["error"]
    assert (state["failed_step"], state["has_key"]) == ("signing_out", False)
    await page.connect(tab)
    assert KEY not in page.models.tried[-1].values()


@pytest.mark.parametrize("fails", [False, True])
async def test_signing_out_leaves_nothing_a_scan_could_start_with(
    monkeypatch: pytest.MonkeyPatch, page: _Start, fails: bool
) -> None:
    ended: list[str] = []

    async def sign_out(profile: str) -> bool:
        ended.append(profile)
        if fails:
            raise ValueError("AWS did not confirm its end")
        return True

    monkeypatch.setattr(web_setup, "sign_out_of_aws", sign_out)
    tab = await page.tab()
    await page.connect(tab, model="bedrock/x", aws_profile="pentest")
    state = await _sign_out(page, tab, "aws", "pentest")
    assert ended == ["pentest"]
    assert state["verified"] is None
    assert state["error"] == ("AWS did not confirm its end" if fails else "")
    assert bool(state["signed_out"]) is not fails
    assert not (await _command(tab, "setup.launch", LAUNCH))["ok"]


async def test_the_page_knows_that_chatgpt_was_signed_out(
    monkeypatch: pytest.MonkeyPatch, page: _Start
) -> None:
    monkeypatch.setattr(codex, "logout", lambda: None)
    tab = await page.tab()
    assert page.setup.snapshot()["chatgpt_signed_in"] is None
    assert (await _sign_out(page, tab, "chatgpt"))["chatgpt_signed_in"] is False


async def test_a_running_scan_keeps_its_sign_in(page: _Start) -> None:
    tab = await page.tab()
    await page.connect(tab)
    assert (await _command(tab, "setup.launch", LAUNCH))["ok"]
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert not (await _command(tab, "setup.sign_out", {"service": "key"}))["ok"]


async def test_a_failed_test_of_another_model_keeps_the_tested_one(page: _Start) -> None:
    tab = await page.tab()
    await page.connect(tab)
    page.models.error = "404 no such model"
    await page.connect(tab, model="openai/other")
    assert page.setup.snapshot()["verified"] == TESTED
    other = {**LAUNCH, "connection": {**TESTED, "model": "openai/other"}}
    refused = await _command(tab, "setup.launch", other)
    assert "not the tested model" in refused["error"]["message"]
    assert (await _command(tab, "setup.launch", LAUNCH))["ok"]
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert loader.load_settings().llm.model == "openai/gpt-5.4"


async def test_the_page_sees_what_was_asked_and_answered(page: _Start) -> None:
    tab = await page.tab()
    page.models.hold = asyncio.Event()
    await _command(tab, "setup.connect", {"model": "openai/gpt-5.4"})
    asked = {"model": "openai/gpt-5.4", "question": PREFLIGHT_QUESTION}
    assert page.setup.snapshot()["test"] == asked
    page.models.hold.set()
    await _eventually(lambda: page.setup.phase == "idle")
    assert page.setup.snapshot()["test"] == {**asked, "answer": "OK", "seconds": 0.4}
    page.models.error = "401"
    await page.connect(tab)
    assert page.setup.snapshot()["test"] == asked


async def test_the_models_of_an_aws_account_are_listed_for_that_profile(page: _Start) -> None:
    tab = await page.tab()
    assert (await _command(tab, "setup.list_models", BEDROCK))["ok"]
    await _eventually(lambda: page.setup.phase == "idle")
    offered = page.setup.snapshot()["offered"]
    # The region AWS was asked in: the page left it blank.
    assert offered == {"aws_profile": "pentest", "aws_region": "eu-central-1", "models": OFFER}
    assert page.models.tried[0]["AWS_PROFILE"] == "pentest"
    assert page.setup.snapshot()["verified"] is None

    page.models.error = "The AWS sign-in is missing or has expired. Sign in first"
    await _command(tab, "setup.list_models", BEDROCK)
    await _eventually(lambda: page.setup.phase == "idle")
    snapshot = page.setup.snapshot()
    assert (snapshot["offered"], snapshot["failed_step"]) == (None, "listing")


@pytest.mark.parametrize(
    "fields",
    [
        {"model": "openai/gpt-5.4"},
        {"model": "eu.anthropic.claude"},
        {**BEDROCK, "api_base": "https://proxy.example/v1"},
    ],
)
async def test_aws_is_only_asked_for_its_own_models(page: _Start, fields: dict[str, str]) -> None:
    tab = await page.tab()
    assert not (await _command(tab, "setup.list_models", {**fields, "api_key": KEY}))["ok"]
    assert page.models.tried == []


async def test_a_process_is_kept_ready_only_while_the_start_page_is_open(page: _Start) -> None:
    await _eventually(lambda: page.models.ready)
    tab = await page.tab()
    await page.connect(tab)
    assert page.models.ready
    await _command(tab, "setup.launch", LAUNCH)
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert not page.models.ready


async def test_a_failed_test_does_not_replace_the_known_key(page: _Start) -> None:
    tab = await page.tab()
    await page.connect(tab, api_key=KEY)
    page.models.error = "401"
    await page.connect(tab, api_key="wrong", api_base="https://other.example/v1")
    page.models.error = ""
    await page.connect(tab)
    assert page.models.tried[-1]["LLM_API_KEY"] == KEY


async def test_a_repository_from_the_page_is_cloned_without_a_terminal(
    page: _Start, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cloned: list[bool] = []

    def clone(_url: str, _run: str, _dest: str, *, stop: Any = None) -> str:
        cloned.append(stop is not None)
        return str(tmp_path)

    monkeypatch.setattr("strix.interface.scan_setup.clone_repository", clone)
    tab = await page.tab()
    await page.connect(tab)
    await _command(tab, "setup.launch", {**LAUNCH, "targets": ["https://github.com/acme/shop"]})
    await _eventually(lambda: page.setup.phase == "idle")
    assert cloned == [True]


async def test_two_tabs_cannot_start_two_scans(
    page: _Start, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = threading.Event()
    prepared: list[str] = []
    prepare = session_module.prepare_run

    def slow(args: argparse.Namespace) -> None:
        release.wait(5)
        prepared.append(args.targets_info[0]["original"])
        prepare(args)

    monkeypatch.setattr(session_module, "prepare_run", slow)
    first, second = await page.tab(), await page.tab()
    await page.connect(first)
    assert (await _command(first, "setup.launch", LAUNCH))["ok"]
    other = {**LAUNCH, "targets": ["https://other.example.com"]}
    assert not (await _command(second, "setup.launch", other))["ok"]
    assert not (await _command(second, "setup.connect", {"model": "openai/other"}))["ok"]
    release.set()
    await asyncio.wait_for(page.scan.started.wait(), 5)
    assert prepared == ["https://shop.example.com"]


# --- stopping --------------------------------------------------------------------


async def test_a_model_test_can_be_cancelled_from_the_same_tab(page: _Start) -> None:
    page.models.hold = asyncio.Event()
    tab = await page.tab()
    await _command(tab, "setup.connect", {"model": "openai/gpt-5.4"})
    assert page.setup.phase == "connecting"
    await _command(tab, "setup.cancel", {})
    await _eventually(lambda: page.setup.phase == "idle")
    assert page.setup.snapshot()["verified"] is None


async def test_a_step_cancelled_before_it_began_does_not_block_the_page(page: _Start) -> None:
    page.setup.connect(Connection("openai/gpt-5.4"))
    await page.setup.handle("setup.cancel", {})
    await _eventually(lambda: page.setup.phase == "idle")
    await page.connect(await page.tab())
    assert page.setup.snapshot()["verified"]


async def test_quitting_before_the_start_leaves_nothing_behind(page: _Start) -> None:
    page.models.hold = asyncio.Event()
    tab = await page.tab()
    await _command(tab, "setup.connect", {"model": "openai/gpt-5.4"})
    await _command(tab, "app.quit", {})
    await asyncio.wait_for(page.task, 5)
    assert page.runtime.args.run_name is None
    assert not Path("amberowl_runs").exists()


async def test_quitting_while_preparing_never_starts_the_scan(
    page: _Start, monkeypatch: pytest.MonkeyPatch
) -> None:
    began = threading.Event()
    release = threading.Event()
    prepare = session_module.prepare_run
    ended = threading.Event()

    def slow(args: argparse.Namespace) -> None:
        began.set()
        release.wait(5)
        try:
            prepare(args)
        finally:
            ended.set()

    monkeypatch.setattr(session_module, "prepare_run", slow)
    tab = await page.tab()
    await page.connect(tab)
    await _command(tab, "setup.launch", LAUNCH)
    assert await asyncio.to_thread(began.wait, 5)
    await _command(tab, "app.quit", {})
    await asyncio.wait_for(page.task, 5)
    release.set()
    assert await asyncio.to_thread(ended.wait, 5)
    # A run that never started must not be listed as running.
    assert not Path("amberowl_runs").exists()
    assert not page.scan.started.is_set()
    assert page.runtime.scan_task is None


@pytest.mark.skipif(sys.platform == "win32", reason="uses a shell script as git")
def test_a_hanging_clone_ends_with_the_session(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    git = tmp_path / "git"
    git.write_text(
        '#!/bin/sh\necho "$@" > "$0.args"\necho "$GIT_TERMINAL_PROMPT" >> "$0.args"\nsleep 30\n'
    )
    git.chmod(0o755)
    monkeypatch.setattr(utils.shutil, "which", lambda _name: str(git))
    monkeypatch.setattr(utils.tempfile, "gettempdir", lambda: str(tmp_path))
    failed: list[BaseException] = []
    stop = threading.Event()

    def clone() -> None:
        try:
            utils.clone_repository("--upload-pack=x.git", "run", "repo", stop=stop)
        except ValueError as exc:
            failed.append(exc)

    thread = threading.Thread(target=clone)
    thread.start()
    written = tmp_path / "git.args"
    deadline = time.monotonic() + 5
    while not (written.exists() and written.read_text().count("\n") == 2):
        assert time.monotonic() < deadline
        time.sleep(0.01)
    stop.set()
    thread.join(5)
    assert not thread.is_alive()
    assert failed
    # After "--" git cannot take a target for an option.
    assert written.read_text().startswith("clone -- --upload-pack=x.git ")
    assert written.read_text().endswith("\n0\n")


# --- where a key may go ----------------------------------------------------------

OPENAI = Connection("openai/gpt-5.4", api_key=KEY)


@pytest.mark.parametrize(
    ("wanted", "kept"),
    [
        (Connection("openai/gpt-5.4-mini"), True),
        (Connection("gpt-5.4-mini"), True),
        (Connection("anthropic/claude-opus-5-5"), False),
        (Connection("bedrock/us.anthropic.claude-opus-5-5"), False),
        (Connection("openai/gpt-5.4", api_base="https://other.example/v1"), False),
    ],
)
def test_a_blank_key_is_only_kept_for_the_same_endpoint(wanted: Connection, kept: bool) -> None:
    startup = {
        "STRIX_LLM": OPENAI.model,
        "OPENAI_API_BASE": "",
        "LLM_API_KEY": KEY,
        "LLM_EXTRA_HEADERS": '{"X-Team": "a"}',
        "STRIX_EFFORT_LLMS": "openai/small",
        "PATH": "/bin",
    }
    environment = connection_env(with_known_key(wanted, OPENAI, startup), OPENAI, startup)
    assert (KEY in environment.values()) is kept
    assert (environment["LLM_EXTRA_HEADERS"] != "{}") is kept
    assert bool(environment["STRIX_EFFORT_LLMS"]) is kept
    assert "OPENAI_API_BASE" not in environment
    assert environment["PATH"] == "/bin"


def test_an_openai_key_in_the_shell_only_goes_to_openai() -> None:
    startup = {"OPENAI_API_KEY": KEY}
    nothing = Connection("")
    openai = with_known_key(Connection("openai/gpt-5.4"), nothing, startup)
    assert openai.api_key == KEY
    for wanted in (
        Connection("anthropic/claude-opus-5-5"),
        Connection("openai/x", api_base="https://other.example/v1"),
    ):
        environment = connection_env(with_known_key(wanted, nothing, startup), nothing, startup)
        assert KEY not in environment.values()


def test_the_key_of_a_proxy_never_goes_to_openai() -> None:
    startup = {"OPENAI_BASE_URL": "https://proxy.example/v1", "OPENAI_API_KEY": KEY}
    known = Connection("", api_key=KEY, api_base="https://proxy.example/v1")
    assert with_known_key(Connection("openai/gpt-5.4"), known, startup).api_key == ""
    same = Connection("openai/gpt-5.4", api_base="https://proxy.example/v1")
    assert with_known_key(same, known, startup).api_key == KEY


def test_gateway_headers_without_a_model_stay_with_the_gateway() -> None:
    startup = {"LLM_API_BASE": "https://gw.example", "LLM_EXTRA_HEADERS": '{"X-Token": "t"}'}
    known = Connection("", api_base="https://gw.example")
    away = connection_env(Connection("anthropic/claude"), known, startup)
    assert away["LLM_EXTRA_HEADERS"] == "{}"
    there = Connection("anthropic/claude", api_base="https://gw.example")
    assert connection_env(there, known, startup)["LLM_EXTRA_HEADERS"] == '{"X-Token": "t"}'


def test_a_provider_key_from_the_shell_does_not_go_to_a_typed_address() -> None:
    startup = {"ANTHROPIC_API_KEY": KEY, "EXA_API_KEY": "search"}
    os.environ.update(startup)
    wanted = Connection("anthropic/claude", api_base="https://typed.example")
    environment = connection_env(wanted, Connection(""), startup)
    assert KEY not in environment.values()
    adopt(environment)
    assert "ANTHROPIC_API_KEY" not in os.environ
    assert os.environ["EXA_API_KEY"] == "search"
    direct = connection_env(Connection("anthropic/claude"), Connection(""), startup)
    assert direct["ANTHROPIC_API_KEY"] == KEY


def test_a_bearer_key_does_not_override_a_newly_chosen_profile() -> None:
    model = "bedrock/us.anthropic.claude-opus-5-5"
    known = Connection(model, api_key=KEY)
    assert with_known_key(Connection(model, aws_profile="pentest"), known, {}).api_key == ""
    assert with_known_key(Connection(model), known, {}).api_key == KEY


@pytest.mark.parametrize(
    ("variables", "refused"),
    [
        ({"STRIX_DEDUPE_MODEL": "openai/small"}, True),
        ({"STRIX_ACTION_APPROVAL_MODEL": "openai/small"}, True),
        ({"ACTION_APPROVAL_API_BASE": "https://judge.example"}, True),
        ({"STRIX_DEDUPE_MODEL": "openai/small", "DEDUPE_LLM_API_KEY": "own"}, False),
        ({"STRIX_DEDUPE_MODEL": "anthropic/small"}, False),
        ({}, False),
    ],
)
async def test_a_side_model_never_gets_the_key_of_another_provider(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    models: _Models,
    variables: dict[str, str],
    refused: bool,
) -> None:
    for name in (
        "STRIX_DEDUPE_MODEL",
        "DEDUPE_LLM_API_KEY",
        "STRIX_ACTION_APPROVAL_MODEL",
        "ACTION_APPROVAL_API_BASE",
    ):
        monkeypatch.delenv(name, raising=False)
    os.environ.update(variables)
    async with _open(monkeypatch, tmp_path, models, []) as page:
        tab = await page.tab()
        answer = await _command(tab, "setup.connect", {"model": "anthropic/claude", "api_key": KEY})
        assert answer["ok"] is not refused
        assert bool(models.tried) is not refused


def test_a_chosen_aws_profile_wins_over_keys_from_the_shell() -> None:
    startup = {
        "AWS_ACCESS_KEY_ID": "id",
        "AWS_SECRET_ACCESS_KEY": "other",
        "AWS_BEARER_TOKEN_BEDROCK": "token",
        "AWS_REGION_NAME": "us-east-1",
    }
    model = "bedrock/us.anthropic.claude-opus-5-5"
    chosen = Connection(model, aws_profile="pentest", aws_region="eu-central-1")
    environment = connection_env(chosen, Connection(""), startup)
    assert environment["AWS_PROFILE"] == "pentest"
    assert environment["AWS_REGION_NAME"] == environment["AWS_REGION"] == "eu-central-1"
    assert not {"AWS_ACCESS_KEY_ID", "AWS_BEARER_TOKEN_BEDROCK"} & set(environment)
    # An unchanged connection behaves as it does on the command line.
    shell = startup | {"AWS_PROFILE": "work"}
    unchanged = Connection(model, aws_profile="work")
    assert connection_env(unchanged, unchanged, shell) == shell
    without = connection_env(Connection(model), Connection(""), startup)
    assert without["AWS_ACCESS_KEY_ID"] == "id"


def test_adopting_a_connection_replaces_the_one_from_the_config_file(tmp_path: Path) -> None:
    (tmp_path / "cli-config.json").write_text(
        json.dumps({"env": {"STRIX_LLM": "openai/old", "LLM_API_KEY": "old-key"}})
    )
    assert loader.load_settings().llm.model == "openai/old"
    os.environ["OPENAI_API_KEY"] = "stale"
    startup = dict(os.environ)
    adopt(connection_env(Connection("anthropic/claude"), Connection("openai/old"), startup))
    llm = loader.load_settings().llm
    assert (llm.model, llm.api_key or None) == ("anthropic/claude", None)
    assert "OPENAI_API_KEY" not in os.environ
    loader.persist_current()
    assert "old-key" not in (tmp_path / "cli-config.json").read_text()


# --- the child process -------------------------------------------------------------


async def test_the_real_check_reports_a_reason_and_no_key(tmp_path: Path) -> None:
    """Nothing listens on the port: this runs the whole child without leaving the machine."""
    with contextlib.closing(bind_loopback(0)) as listener:
        port = listener.getsockname()[1]
    wanted = Connection("openai/x", api_key=KEY, api_base=f"http://127.0.0.1:{port}/v1")
    startup = {**os.environ, "HOME": str(tmp_path), "LLM_PREFLIGHT_TIMEOUT": "2"}
    checker = model_check.ModelChecker(startup)
    error = (await checker.ask(connection_env(wanted, Connection(""), startup)))["error"]
    assert "without a result" not in error
    assert KEY not in error


async def test_the_real_check_brings_back_the_answer(tmp_path: Path) -> None:
    asked: list[tuple[str, str]] = []

    async def reply(request: web.Request) -> web.Response:
        body = await request.json()
        asked.append((request.headers["Authorization"], body["messages"][-1]["content"]))
        message = {"role": "assistant", "content": f"OK {KEY}"}
        choice = {"index": 0, "finish_reason": "stop", "message": message}
        head = {"id": "x", "object": "chat.completion", "created": 1, "model": "x"}
        return web.json_response({**head, "choices": [choice]})

    app = web.Application()
    app.router.add_post("/v1/chat/completions", reply)
    runner = web.AppRunner(app)
    await runner.setup()
    listener = bind_loopback(0)
    port = listener.getsockname()[1]
    await web.SockSite(runner, listener).start()
    startup = {**os.environ, "HOME": str(tmp_path)}
    wanted = Connection("openai/x", api_key=KEY, api_base=f"http://127.0.0.1:{port}/v1")
    checker = model_check.ModelChecker(startup)
    try:
        checker.warm()
        result = await checker.ask(connection_env(wanted, Connection(""), startup))
    finally:
        await runner.cleanup()
    assert result["answer"] == "OK [hidden]"
    assert result["seconds"] >= 0
    # One test must cost one question.
    assert asked == [(f"Bearer {KEY}", PREFLIGHT_QUESTION)]


def test_a_process_started_ahead_knows_no_credentials() -> None:
    names = [
        "LLM_API_KEY",
        "LLM_API_BASE",
        "OPENAI_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "DEDUPE_LLM_API_KEY",
        "AWS_PROFILE",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_BEARER_TOKEN_BEDROCK",
    ]
    assert without_credentials({**dict.fromkeys(names, "x"), "PATH": "/bin"}) == {"PATH": "/bin"}


async def test_the_process_kept_ready_is_replaced_and_ended(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    code = "import sys; sys.stdin.buffer.read(); print('{}')"
    monkeypatch.setattr(model_check, "_command", lambda: [sys.executable, "-c", code])
    checker = model_check.ModelChecker({})
    checker.warm()
    first = checker._spare
    assert first is not None
    checker.warm()
    assert checker._spare is first
    first.kill()
    first.wait()
    assert await checker.ask({}) == {}
    checker.warm()
    last = checker._spare
    assert last is not None
    checker.close()
    await _eventually(lambda: last.poll() is not None)
    assert last.returncode == 0


def test_a_process_nobody_needed_ends_without_reading_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(model_check.sys, "stdin", MagicMock(buffer=io.BytesIO()))
    monkeypatch.setattr(model_check, "load_settings", MagicMock(side_effect=AssertionError))
    assert model_check.main([]) == 0


def test_a_key_quoted_by_the_provider_is_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    os.environ |= {"STRIX_LLM": "openai/x", "LLM_API_KEY": KEY}

    async def refuse() -> None:
        raise RuntimeError(f"Incorrect API key provided: {KEY}")

    monkeypatch.setattr(model_check, "warm_up_llm", refuse)
    assert model_check._ask() == {"error": "Incorrect API key provided: [hidden]"}


def test_a_key_in_the_answer_is_hidden_before_the_answer_is_cut(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    os.environ |= {"STRIX_LLM": "bedrock/x", "AWS_SECRET_ACCESS_KEY": KEY}

    async def echo() -> str:
        return "x" * 195 + KEY

    monkeypatch.setattr(model_check, "warm_up_llm", echo)
    assert model_check._ask()["answer"] == "x" * 195 + "[hidd"


async def test_a_cancelled_check_ends_its_process(monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[subprocess.Popen[bytes]] = []
    popen = subprocess.Popen

    def record(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        started.append(popen(*args, **kwargs))
        return started[-1]

    sleeper = [sys.executable, "-c", "import time; time.sleep(30)"]
    monkeypatch.setattr(model_check, "_command", lambda: sleeper)
    monkeypatch.setattr(model_check.subprocess, "Popen", record)
    check = asyncio.create_task(model_check.ModelChecker(os.environ).ask(os.environ))
    await _eventually(lambda: bool(started))
    check.cancel()
    with pytest.raises(asyncio.CancelledError):
        await check
    await _eventually(lambda: started[0].poll() is not None)
