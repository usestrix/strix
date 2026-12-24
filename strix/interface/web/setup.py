"""The start page: choose the model, targets, scope and brief, then start the scan."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import math
import os
import re
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

from botocore.exceptions import BotoCoreError

from strix.config import codex, load_settings
from strix.core.auth_profiles import (
    AuthProfile,
    load_auth_profiles,
    register_auth_profiles,
    summarize_auth_profiles,
)
from strix.core.paths import current_folder
from strix.core.run_lock import release_runs
from strix.core.scope_policy import parse_rules
from strix.core.secrets_vault import get_vault
from strix.interface.scan_setup import HOST_GATEWAY_HOSTNAME, PREFLIGHT_QUESTION
from strix.interface.tui.backend.projection import SCAN_MODES
from strix.interface.utils import chosen_run_name, rewrite_localhost_auth_profiles
from strix.interface.web import options as scan_options
from strix.interface.web.connection import (
    Connection,
    adopt,
    configured_connection,
    connection_env,
    forget,
    side_model_problem,
    with_known_key,
)
from strix.interface.web.continue_run import continued_args, describe
from strix.interface.web.folders import list_folders, usable_folder, work_in
from strix.interface.web.model_check import ModelChecker
from strix.interface.web.profiles import MAX_PROFILES, profiles_from_page, save_profiles
from strix.interface.web.retest_run import describe_retest, source_of
from strix.interface.web.signin import (
    read_aws_config,
    sign_in_to_aws,
    sign_in_to_chatgpt,
    sign_out_of_aws,
    sign_out_of_chatgpt,
    sso_config,
)
from strix.interface.web.start_check import check_start


if TYPE_CHECKING:
    from collections.abc import Coroutine
    from pathlib import Path

    from strix.core.retest import RetestSource
    from strix.interface.tui.runtime import ScanSession

logger = logging.getLogger(__name__)

SETUP_COMMANDS = frozenset(
    {
        "setup.defaults",
        "setup.check",
        "setup.connect",
        "setup.list_models",
        "setup.sign_in",
        "setup.sign_out",
        "setup.cancel",
        "setup.launch",
        "setup.stored_scan",
        "setup.retest_scan",
        "folder.list",
        "folder.open",
    }
)
# A new field here belongs into the page, which a test compares with it.
LAUNCH_FIELDS = frozenset(
    {
        "connection",
        "folder",
        "name",
        "targets",
        "hard_scope",
        "scope_allow",
        "scope_passage",
        "auth_profiles",
        "brief",
        "scan_mode",
        "max_budget_usd",
        "rate_limit",
        "report_language",
        "cvss_version",
        "check_plan",
        "fresh_rules",
        "check_levels",
        "files",
        "secrets",
        "scope_mode",
        "diff_base",
        "skills",
        "retest",
        "retest_digest",
    }
)
CONTINUE_FIELDS = frozenset({"connection", "folder", "resume", "max_budget_usd"})
# What the controller shows of a scan, and gets back when continuing one fails.
_SHOWN = ("targets", "scan_mode", "instruction", "max_budget_usd")
MAX_TARGETS = 50
MAX_PATH = 4096
MAX_BRIEF = 40_000
# A longer brief from the command line is used, but too big to edit in the page.
_MAX_EDITABLE_BRIEF = 10_000
_AWS_NAME = re.compile(r"[\w.@:+/ -]{0,128}")
_AWS_REGION = re.compile(r"[a-z0-9-]{0,32}")


def _text(payload: dict[str, Any], name: str, maximum: int) -> str:
    value = payload.get(name, "")
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    value = value.strip()
    if len(value) > maximum:
        raise ValueError(f"{name} is longer than {maximum} characters")
    return value


def _line(payload: dict[str, Any], name: str, maximum: int) -> str:
    value = _text(payload, name, maximum)
    if any(char.isspace() or not char.isprintable() for char in value):
        raise ValueError(f"{name} must not contain spaces or control characters")
    return value


def _lines(payload: dict[str, Any], name: str) -> list[str]:
    values = payload.get(name, [])
    if not isinstance(values, list) or not all(
        isinstance(value, str) for value in cast("list[object]", values)
    ):
        raise TypeError(f"{name} must be a list of strings")
    cleaned = [value.strip() for value in cast("list[str]", values)]
    if len(cleaned) > MAX_TARGETS or any(len(value) > 2048 for value in cleaned):
        raise ValueError(f"{name} has too many or too long entries")
    if any(not value.isprintable() for value in cleaned):
        raise ValueError(f"{name} must not contain control characters")
    return list(dict.fromkeys(value for value in cleaned if value))


def flag(payload: dict[str, Any], name: str) -> bool:
    value = payload.get(name, False)
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be a boolean")
    return value


def _budget(payload: dict[str, Any]) -> float | None:
    value = payload.get("max_budget_usd")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise TypeError("max_budget_usd must be a number")
    if not math.isfinite(value) or value <= 0:
        raise ValueError("The budget must be greater than 0")
    return float(value)


def _refuse_unknown_fields(payload: dict[str, Any]) -> None:
    known = CONTINUE_FIELDS if payload.get("resume") else LAUNCH_FIELDS
    if unknown := payload.keys() - known:
        # Better than a scan that runs without an option someone chose.
        raise ValueError(f"Unknown option: {min(unknown)}")


def _aws_profiles() -> list[dict[str, Any]]:
    try:
        config = read_aws_config()
    except (BotoCoreError, OSError):
        logger.warning("could not read the AWS configuration", exc_info=True)
        return []
    profiles = cast("dict[str, dict[str, Any]]", config.get("profiles", {}))
    return [
        {
            "name": name,
            "region": str(profile.get("region", "")),
            "sso": sso_config(config, name) is not None,
        }
        for name, profile in sorted(profiles.items())
    ][:200]


class ScanSetup:
    """What the start page may do, one step at a time, whichever tab asks."""

    def __init__(self, session: ScanSession, *, opens_browser: bool = False) -> None:
        self._opens_browser = opens_browser
        self._sign_in: dict[str, str] | None = None
        self._signed_in = ""
        self._signed_out = ""
        # Unknown until this page signs in or out.
        self._chatgpt: bool | None = None
        self._session = session
        self._controller = session.controller
        self._startup = dict(os.environ)
        self._configured = configured_connection()
        self._known = self._configured
        # The connection that passed its test and will run the scan.
        self._environment: dict[str, str] | None = None
        self._checker = ModelChecker(self._startup)
        self._test: dict[str, Any] | None = None
        self._offered: dict[str, Any] | None = None
        self._task: asyncio.Task[None] | None = None
        self.phase = "idle"
        self.error = ""
        self._failed_step = ""
        self._given_brief = self._controller.instruction
        self._typed_secrets: set[str] = set()
        # Those of the command line, which an attempt that failed must not add to.
        self._given_options = dict(vars(session.args))

    def snapshot(self) -> dict[str, Any]:
        verified = self._known if self._environment is not None else None
        return {
            "phase": self.phase,
            "error": self.error,
            "failed_step": self._failed_step if self.error else "",
            "sign_in": self._sign_in,
            "signed_in": self._signed_in,
            "signed_out": self._signed_out,
            "has_key": self._has_key(),
            "chatgpt_signed_in": self._chatgpt,
            "test": self._test,
            "offered": self._offered,
            "verified": self._public(verified) if verified else None,
        }

    @staticmethod
    def _public(connection: Connection) -> dict[str, Any]:
        """Everything but the key, which never goes back to a page."""
        return {
            "model": connection.model,
            "api_base": connection.api_base,
            "aws_profile": connection.aws_profile,
            "aws_region": connection.aws_region,
        }

    def _has_key(self) -> bool:
        return bool(self._known.api_key and (self._known.model or self._known.api_base))

    async def handle(  # noqa: PLR0911, PLR0912
        self, command: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        if not self._controller.setup_mode:
            raise RuntimeError("The scan has already started")
        if command == "setup.defaults":
            return await self._defaults()
        if command == "setup.check":
            return self._check(payload)
        if command == "setup.stored_scan":
            return await asyncio.to_thread(describe, _line(payload, "name", 256))
        if command == "setup.retest_scan":
            return await asyncio.to_thread(describe_retest, _line(payload, "name", 256))
        if command == "folder.list":
            return await asyncio.to_thread(list_folders, _text(payload, "path", MAX_PATH))
        if command == "setup.cancel":
            if self.phase in {"connecting", "listing", "signing_in"} and self._task is not None:
                self._task.cancel()
            return {}
        if self.phase != "idle":
            raise RuntimeError("Another step is still running")
        if command == "folder.open":
            work_in(
                usable_folder(_text(payload, "path", MAX_PATH), _text(payload, "new_folder", 255))
            )
            # Every tab of the start page shows it.
            self._controller.notify_changed()
        elif command == "setup.connect":
            self.connect(self._wanted_connection(payload))
        elif command == "setup.list_models":
            self._list_models(self._wanted_connection(payload))
        elif command == "setup.sign_in":
            self._begin_sign_in(payload)
        elif command == "setup.sign_out":
            self._begin_sign_out(payload)
        else:
            self._launch(payload)
        return {}

    async def _defaults(self) -> dict[str, Any]:
        args = self._session.args
        brief = self._given_brief
        return {
            **self._public(self._known),
            "chatgpt_signed_in": await asyncio.to_thread(codex.read_record) is not None,
            "aws_profiles": await asyncio.to_thread(_aws_profiles),
            "targets": list(self._controller.targets),
            "brief": brief if len(brief) <= _MAX_EDITABLE_BRIEF else "",
            "long_brief": len(brief) if len(brief) > _MAX_EDITABLE_BRIEF else 0,
            "scan_mode": self._controller.scan_mode,
            "max_budget_usd": self._controller.max_budget_usd,
            "given_profiles": [
                {"name": profile["name"], "role": profile["role"]}
                for profile in summarize_auth_profiles(self._given_profiles())
            ],
            "hard_scope": bool(getattr(args, "hard_scope", False)),
            "scope_allow": list(getattr(args, "scope_allow", None) or []),
            "scope_passage": list(getattr(args, "scope_passage", None) or []),
            "options": await asyncio.to_thread(
                scan_options.defaults, argparse.Namespace(**self._given_options)
            ),
        }

    def _check(self, payload: dict[str, Any]) -> dict[str, Any]:
        verified = self._public(self._known) if self._environment is not None else None
        specs = cast("list[str]", self._given_options.get("secret_specs") or [])
        return check_start(
            payload,
            verified=verified,
            given_accounts=[profile.name for profile in self._given_profiles()],
            given_secrets=[spec.partition("=")[0] for spec in specs],
        )

    def _given_profiles(self) -> list[AuthProfile]:
        """Test accounts from ``--auth-profile``."""
        # Not from session.args: during a start these hold the typed accounts too.
        return self._given_options.get("auth_profiles") or []

    # --- model connection ---

    def check_configured(self) -> None:
        """Try what the shell or the config file already names, like the TUI does."""
        if self._configured.model:
            self.connect(self._configured)
        else:
            self._checker.warm()

    def _wanted_connection(self, payload: dict[str, Any]) -> Connection:
        wanted = Connection(
            model=_line(payload, "model", 256),
            api_key=_line(payload, "api_key", 8192),
            api_base=_line(payload, "api_base", 2048),
            aws_profile=_text(payload, "aws_profile", 128),
            aws_region=_text(payload, "aws_region", 32),
        )
        if not wanted.model:
            raise ValueError("Enter a model first")
        if wanted.api_base:
            address = urlsplit(wanted.api_base)
            if address.scheme not in {"http", "https"} or not address.hostname:
                raise ValueError("The API address must start with http:// or https://")
        if not _AWS_NAME.fullmatch(wanted.aws_profile):
            raise ValueError("The AWS profile name has unexpected characters")
        if not _AWS_REGION.fullmatch(wanted.aws_region):
            raise ValueError("The AWS region has unexpected characters")
        wanted = with_known_key(wanted, self._known, self._startup)
        if problem := side_model_problem(wanted, self._configured, load_settings()):
            raise ValueError(problem)
        return wanted

    def connect(self, wanted: Connection) -> None:
        self._test = {"model": wanted.model, "question": PREFLIGHT_QUESTION}
        self._begin("connecting", self._connect(wanted))

    async def _connect(self, wanted: Connection) -> None:
        environment = connection_env(wanted, self._configured, self._startup)
        try:
            result = await self._checker.ask(environment)
        finally:
            self._checker.warm()
        self.error = result.get("error", "")
        if not self.error:
            self._known = wanted
            self._environment = environment
            self._test = {**(self._test or {}), **result}
        elif wanted == self._known:
            # It worked before and does not any more. A failed test of another
            # connection says nothing about the tested one.
            self._environment = None

    def _list_models(self, wanted: Connection) -> None:
        if not wanted.model.startswith("bedrock/"):
            raise ValueError("Only Bedrock offers a list of models")
        if wanted.api_base:
            # The list comes from AWS, which must not get the key of another address.
            raise ValueError("Remove the API address to list the models of AWS")
        self._begin("listing", self._offer_models(wanted))

    async def _offer_models(self, wanted: Connection) -> None:
        self._offered = None
        environment = connection_env(wanted, self._configured, self._startup)
        try:
            result = await self._checker.bedrock_models(environment)
        finally:
            self._checker.warm()
        self.error = result.get("error", "")
        if not self.error:
            self._offered = {
                "aws_profile": wanted.aws_profile,
                "aws_region": result["aws_region"],
                "models": result["models"],
            }

    def _begin_sign_in(self, payload: dict[str, Any]) -> None:
        service = payload.get("service")
        if service == "chatgpt":
            step = sign_in_to_chatgpt(self._show_sign_in, opens=self._opens_browser)
        elif service == "aws":
            profile = _text(payload, "aws_profile", 128)
            if not profile:
                raise ValueError("Choose an AWS profile first")
            step = sign_in_to_aws(
                profile,
                self._show_sign_in,
                opens=self._opens_browser,
                device_code=flag(payload, "device_code"),
            )
        else:
            raise ValueError("Unknown sign-in")
        self._begin("signing_in", self._complete_sign_in(step, service))

    async def _complete_sign_in(self, step: Coroutine[Any, Any, None], service: str) -> None:
        await step
        self._signed_in = service
        self._chatgpt = service == "chatgpt" or self._chatgpt

    def _begin_sign_out(self, payload: dict[str, Any]) -> None:
        service = payload.get("service")
        if service == "aws":
            profile = _text(payload, "aws_profile", 128)
            if not profile:
                raise ValueError("Choose an AWS profile first")
            step = self._leave_aws(profile)
        elif service == "chatgpt":
            step = self._leave_chatgpt()
        elif service == "key":
            step = self._forget()
        else:
            raise ValueError("Unknown sign-in")
        # Whatever happens next, a scan must not start on what was just given up.
        self._environment = None
        self._test = None
        self._offered = None
        self._begin("signing_out", step)

    async def _leave_aws(self, profile: str) -> None:
        self._signed_out = (
            "Signed out of AWS. Access that was already given out can last until it expires."
            if await sign_out_of_aws(profile)
            else "There was no AWS sign-in to end."
        )

    async def _leave_chatgpt(self) -> None:
        await sign_out_of_chatgpt()
        self._chatgpt = False
        self._signed_out = "Signed out. The ChatGPT sign-in was removed from this computer."

    async def _forget(self) -> None:
        # First, so that no key is filled in again if the settings file cannot be written.
        self._configured = self._known = Connection(model="")
        from_shell = forget(self._startup)
        self._configured = self._known = configured_connection()
        self._signed_out = "Model, key and address are forgotten."
        if from_shell:
            self._signed_out += " Your shell sets some of them, so they return with the next start."

    def _show_sign_in(self, url: str, code: str) -> None:
        self._sign_in = {"url": url, "code": code}
        self._controller.notify_changed()

    # --- start ---

    def _launch(self, payload: dict[str, Any]) -> None:
        _refuse_unknown_fields(payload)
        environment = self._environment
        if environment is None:
            raise ValueError("Test the model connection first")
        if payload.get("connection") != self._public(self._known):
            # Another tab may have tested a different one since.
            raise ValueError("This is not the tested model. Test it first")
        if not current_folder():
            raise ValueError("The folder for the scans no longer exists. Choose another one")
        if _text(payload, "folder", MAX_PATH) not in {"", current_folder()}:
            # The page showed the scans, or meant the paths, of the other folder.
            raise ValueError("Another tab changed the folder. Reload this page and check it again")
        if stored := _line(payload, "resume", 256):
            self._begin("launching", self._continue(environment, stored, _budget(payload)))
            return
        # Before anything changes: the findings may be gone since the page showed them.
        retest = self._retest(payload)
        targets = _lines(payload, "targets")
        if not targets:
            raise ValueError("Add at least one target")
        scan_mode = payload.get("scan_mode")
        if scan_mode not in SCAN_MODES:
            raise ValueError(f"scan_mode must be one of: {', '.join(SCAN_MODES)}")
        budget = _budget(payload)
        name = _text(payload, "name", 100)
        chosen_name = chosen_run_name(name) if name else ""
        hard_scope = flag(payload, "hard_scope")
        scope = {
            name: _lines(payload, name) if hard_scope else []
            for name in ("scope_allow", "scope_passage")
        }
        for rules in scope.values():
            parse_rules(rules)
        profiles = profiles_from_page(payload.get("auth_profiles", []))
        given = {profile.name for profile in self._given_profiles()}
        names = [profile.name for profile in profiles]
        if twice := sorted({name for name in names if name in given or names.count(name) > 1}):
            raise ValueError(f"There are two test accounts named {twice[0]}")
        if len(given) + len(profiles) > MAX_PROFILES:
            raise ValueError(
                f"At most {MAX_PROFILES} test accounts are possible, "
                f"{len(given)} of them come from the command line"
            )
        options = scan_options.chosen(payload, self._given_options)
        secrets = scan_options.secrets_from_page(payload.get("secrets", []))
        self._register(profiles, secrets)
        readable = [name, *targets, *scope["scope_allow"], *scope["scope_passage"]]
        if any(get_vault().mask(text) != text for text in readable):
            raise ValueError("The name, a target or the scope contains a secret, and is stored")
        # None keeps a brief from the command line that is too long for the page.
        brief = self._given_brief
        if payload.get("brief") is not None:
            brief = _text(payload, "brief", MAX_BRIEF)
        # Again for one from the command line: it may name a password typed here.
        self._controller.instruction = get_vault().mask(brief)
        self._controller.targets = targets
        self._controller.scan_mode = str(scan_mode)
        self._controller.max_budget_usd = budget
        # The start takes these two from the controller.
        self._controller.scope_mode = options["scope_mode"]
        self._controller.diff_base = options["diff_base"]
        vars(self._session.args).update(
            hard_scope=hard_scope,
            chosen_name=chosen_name,
            retest_source=retest,
            retest_path=retest.path if retest else None,
            **scope,
            **options,
        )
        self._begin("launching", self._start(environment, profiles, secrets))

    def _retest(self, payload: dict[str, Any]) -> RetestSource | None:
        if earlier := _line(payload, "retest", 256):
            return source_of(earlier, _line(payload, "retest_digest", 64))
        return self._given_options.get("retest_source")

    async def _continue(self, environment: dict[str, str], name: str, budget: float | None) -> None:
        """Go on with a stored scan, with its own options but the model tested here."""
        session, controller = self._session, self._controller
        vault = get_vault()
        secrets = vault.snapshot()
        # Typed for another target, by an attempt that failed.
        vault.forget(self._typed_secrets)
        shown = {key: getattr(controller, key) for key in _SHOWN}
        given = dict(vars(session.args))
        # Without what such an attempt chose, like a rate limit.
        vars(session.args).update(self._given_options)
        try:
            continued = await asyncio.to_thread(continued_args, session.args, name)
            continued.max_budget_usd = budget
            continued.max_turns = controller.max_turns
            session.continued = continued
            controller.targets = [str(target["original"]) for target in continued.targets_info]
            controller.scan_mode = continued.scan_mode
            controller.instruction = continued.user_instruction or ""
            controller.max_budget_usd = budget
            await self._start(environment, [], {})
        except BaseException:
            session.continued = None
            vars(session.args).clear()
            vars(session.args).update(given)
            release_runs()
            for key, value in shown.items():
                setattr(controller, key, value)
            vault.restore(secrets)
            raise

    def _register(self, profiles: list[AuthProfile], secrets: dict[str, str]) -> None:
        """Put the secrets into the vault, without those of an attempt that failed."""
        vault = get_vault()
        vault.forget(self._typed_secrets)
        before = set(vault.names())
        try:
            register_auth_profiles(profiles)
            if taken := sorted(secrets.keys() & set(vault.names())):
                raise ValueError(f"There is already a secret named {taken[0]}")
            for name, value in secrets.items():
                vault.register(name, value)
        finally:
            self._typed_secrets = set(vault.names()) - before

    async def _start(
        self, environment: dict[str, str], profiles: list[AuthProfile], secrets: dict[str, str]
    ) -> None:
        self._checker.close()
        adopt(environment)
        self._session.model_verified = True
        args = self._session.args
        before = {
            name: list(getattr(args, name, None) or [])
            for name in ("auth_profiles", "auth_profile_paths", "secret_specs")
        }
        path: Path | None = None
        specs: list[str] = []
        try:
            if profiles:
                path = save_profiles(profiles)
                # From the file, so that a resumed run gets the same.
                loaded = rewrite_localhost_auth_profiles(
                    load_auth_profiles([path]), HOST_GATEWAY_HOSTNAME
                )
                args.auth_profiles = [*before["auth_profiles"], *loaded]
                args.auth_profile_paths = [*before["auth_profile_paths"], str(path)]
            if secrets:
                specs = scan_options.save_secrets(secrets)
                args.secret_specs = [*before["secret_specs"], *specs]
            await self._controller.handle("setup.start", {})
        except BaseException as error:
            # The form still has them, and the next attempt saves them again.
            vars(args).update(before)
            scan_options.remove_secrets(specs)
            if path is not None:
                path.unlink(missing_ok=True)
            if str(error).startswith("Diff-scope is active"):
                raise ValueError(
                    "Code changes only needs a target that is a git repository"
                ) from error
            if "--diff-base" in str(error):
                raise ValueError(
                    "The default branch of the repository was not found. "
                    "Enter under Code changes what to compare with"
                ) from error
            raise

    # --- one step at a time ---

    def _begin(self, phase: str, step: Coroutine[Any, Any, None]) -> None:
        self.phase = phase
        self.error = ""
        self._signed_in = ""
        self._signed_out = ""
        self._failed_step = phase
        self._task = asyncio.create_task(self._run(step))
        # Not in _run: a task cancelled before its first step never gets there.
        self._task.add_done_callback(lambda _task: self._finished(step))
        self._controller.notify_changed()

    async def _run(self, step: Coroutine[Any, Any, None]) -> None:
        try:
            await step
        except Exception as exc:
            logger.exception("start page step %s failed", self.phase)
            self.error = str(exc) or type(exc).__name__

    def _finished(self, step: Coroutine[Any, Any, None]) -> None:
        step.close()
        self._sign_in = None
        self.phase = "idle"
        self._controller.notify_changed()

    async def close(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
        self._checker.close()
