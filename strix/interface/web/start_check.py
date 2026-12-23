"""What is still to do before a scan can start, for the page and the window alike.

It only guides the person who fills in the form; the launch checks everything again. Values
of passwords and secrets are not sent for this, only whether there is one.
"""

from __future__ import annotations

import re
from typing import Any, cast

from strix.core.auth_profiles import (
    _NAME_RE as ACCOUNT_NAME,  # pyright: ignore[reportPrivateUsage]
)
from strix.core.secrets_vault import (
    _NAME_RE as SECRET_NAME,  # pyright: ignore[reportPrivateUsage]
)
from strix.core.traffic import MAX_RATE_LIMIT, MIN_RATE_LIMIT
from strix.interface.web.profiles import MAX_PROFILES


# What Number() of the page reads as the same value.
_NUMBER = re.compile(r"(?:[0-9]{1,15}(?:\.[0-9]{0,15})?|\.[0-9]{1,15})")
_NAME_RULE = "The name may have letters, digits, dots, - and _."


def _text(fields: dict[str, Any], name: str) -> str:
    value = fields.get(name, "")
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    return value.strip()


def _entries(payload: dict[str, Any], name: str) -> list[dict[str, Any]]:
    entries = payload.get(name, [])
    if not isinstance(entries, list) or not all(
        isinstance(entry, dict) for entry in cast("list[object]", entries)
    ):
        raise TypeError(f"{name} must be a list of objects")
    return cast("list[dict[str, Any]]", entries)


def _number(text: str) -> float | None:
    return float(text) if _NUMBER.fullmatch(text) else None


def is_tested(payload: dict[str, Any], verified: dict[str, Any] | None) -> bool:
    """Whether the form still names the connection that passed its test."""
    # A key typed after the test has not been tested, so it counts as a change.
    if verified is None or payload.get("key_typed"):
        return False
    wanted = payload.get("connection")
    if not isinstance(wanted, dict):
        raise TypeError("connection must be an object")
    names = ["model", "api_base"]
    if str(verified["model"]).startswith("bedrock/"):
        names += ["aws_profile", "aws_region"]
    fields = cast("dict[str, Any]", wanted)
    return all(_text(fields, name) == verified[name] for name in names)


def _account_problems(account: dict[str, Any], names: list[str]) -> list[str]:
    name = _text(account, "name")
    page = _text(account, "session_check_url")
    checks = (
        (not name, "Needs a name."),
        (bool(name) and not ACCOUNT_NAME.match(name), _NAME_RULE),
        (bool(name) and names.count(name) > 1, f"There is another account named {name}."),
        (not account.get("has_secret"), "Needs a password, a header or a cookie."),
        (bool(account.get("padded")), "The password starts or ends with a space."),
        (
            bool(page) and not page.startswith(("http://", "https://")),
            "The page only this account sees must start with http:// or https://.",
        ),
        (
            bool(_text(account, "session_check_contains")) and not page,
            "The text to look for needs the page only this account sees.",
        ),
    )
    return [problem for applies, problem in checks if applies]


def _secret_problems(secret: dict[str, Any], names: list[str]) -> list[str]:
    name = _text(secret, "name")
    checks = (
        (not name, "Needs a name."),
        (not SECRET_NAME.match(name), _NAME_RULE),
        (names.count(name) > 1, f"There is another secret named {name}."),
        (not secret.get("has_value"), "Needs a value."),
        (bool(secret.get("padded")), "The value starts or ends with a space."),
    )
    # One at a time: the row has room for one line.
    return [problem for applies, problem in checks if applies][:1]


def check_start(
    payload: dict[str, Any],
    *,
    verified: dict[str, Any] | None,
    given_accounts: list[str],
    given_secrets: list[str],
) -> dict[str, Any]:
    """``given_*`` are names from the command line, which count as taken."""
    tested = is_tested(payload, verified)
    budget = _text(payload, "budget")
    amount = _number(budget)
    spent = payload.get("spent", 0)
    if isinstance(spent, bool) or not isinstance(spent, int | float):
        raise TypeError("spent must be a number")
    budget_ok = not budget or (amount is not None and amount > spent)
    if payload.get("stored"):
        # A stored scan brings everything else along.
        for_stored = ((not tested, "test the model"), (not budget_ok, "raise the budget"))
        return {
            "tested": tested,
            "budget_ok": budget_ok,
            "rate_ok": True,
            "accounts": [],
            "secrets": [],
            "missing": [step for applies, step in for_stored if applies],
        }

    rate_limit = _text(payload, "rate_limit")
    rate = _number(rate_limit)
    rate_ok = not rate_limit or (rate is not None and MIN_RATE_LIMIT <= rate <= MAX_RATE_LIMIT)
    accounts, secrets = _entries(payload, "accounts"), _entries(payload, "secrets")
    names = [*given_accounts, *(_text(account, "name") for account in accounts)]
    account_problems = [_account_problems(account, names) for account in accounts]
    names = [*given_secrets, *(_text(secret, "name") for secret in secrets)]
    secret_problems = [_secret_problems(secret, names) for secret in secrets]
    accounts_ok = not any(account_problems) and len(accounts) + len(given_accounts) <= MAX_PROFILES
    steps = (
        (not tested, "test the model"),
        (not payload.get("targets"), "add a target"),
        (not accounts_ok, "complete the test accounts"),
        (not budget_ok, "correct the budget"),
        (not rate_ok, "correct the rate limit"),
        (any(secret_problems), "complete the secrets"),
    )
    return {
        "tested": tested,
        "budget_ok": budget_ok,
        "rate_ok": rate_ok,
        "accounts": account_problems,
        "secrets": secret_problems,
        "missing": [step for applies, step in steps if applies],
    }


__all__ = ["check_start", "is_tested"]
