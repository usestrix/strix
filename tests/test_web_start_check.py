"""What the start page and the window say is still to do."""

from __future__ import annotations

from typing import Any

import pytest

from strix.core.auth_profiles import AuthProfile
from strix.interface.web.start_check import check_start
from tests.test_web_gui import _command
from tests.test_web_setup import (  # noqa: F401 - fixtures
    LAUNCH,
    TESTED,
    _open,
    _own_environment,
    _Start,
    models,
    page,
)


BEDROCK = {**TESTED, "model": "bedrock/eu.x", "aws_profile": "pentest", "aws_region": "eu-west-1"}
ACCOUNT = {"name": "admin", "has_secret": True}


def _check(verified: dict[str, Any] | None = TESTED, **fields: Any) -> dict[str, Any]:
    given_accounts = fields.pop("given_accounts", [])
    given_secrets = fields.pop("given_secrets", [])
    payload = {"connection": TESTED, "targets": ["https://shop.example.com"], **fields}
    return check_start(
        payload, verified=verified, given_accounts=given_accounts, given_secrets=given_secrets
    )


def test_a_complete_form_has_nothing_to_do() -> None:
    found = _check(
        budget="5",
        rate_limit="2.5",
        accounts=[ACCOUNT],
        secrets=[{"name": "api_key", "has_value": True}],
    )
    assert found["missing"] == []
    assert found["tested"]
    assert (found["accounts"], found["secrets"]) == ([[]], [[]])


def test_an_empty_form_names_every_step_in_order() -> None:
    found = _check(
        None, targets=[], budget="x", rate_limit="0", accounts=[{}], secrets=[{"name": "a b"}]
    )
    assert found["missing"] == [
        "test the model",
        "add a target",
        "complete the test accounts",
        "correct the budget",
        "correct the rate limit",
        "complete the secrets",
    ]
    assert not found["budget_ok"]
    assert not found["rate_ok"]


@pytest.mark.parametrize(
    ("verified", "changed", "tested"),
    [
        (TESTED, {}, True),
        (None, {}, False),
        (TESTED, {"key_typed": True}, False),
        (TESTED, {"connection": {**TESTED, "model": " openai/gpt-5.4 "}}, True),
        (TESTED, {"connection": {**TESTED, "model": "openai/other"}}, False),
        (TESTED, {"connection": {**TESTED, "api_base": "https://else.example"}}, False),
        # The shell can name an AWS profile although the model is not from AWS.
        ({**TESTED, "aws_profile": "pentest"}, {}, True),
        (BEDROCK, {"connection": BEDROCK}, True),
        (BEDROCK, {"connection": {**BEDROCK, "aws_profile": "other"}}, False),
        (BEDROCK, {"connection": {**BEDROCK, "aws_region": ""}}, False),
    ],
)
def test_only_the_tested_connection_counts(
    verified: dict[str, Any] | None, changed: dict[str, Any], tested: bool
) -> None:
    assert _check(verified, **changed)["tested"] is tested


@pytest.mark.parametrize(
    ("budget", "valid"),
    [
        ("", True),
        (" 5 ", True),
        ("0.5", True),
        (".5", True),
        ("5.", True),
        ("0", False),
        ("-1", False),
        ("5,5", False),
        ("1_000", False),
        ("nan", False),
        ("Infinity", False),
        ("1e3", False),
        ("\u0665", False),
        ("9" * 400, False),
    ],
)
def test_the_budget_is_a_plain_number(budget: str, valid: bool) -> None:
    assert _check(budget=budget)["budget_ok"] is valid


def test_a_stored_scan_needs_a_model_and_more_than_it_has_spent() -> None:
    assert _check(stored=True, spent=2.5, budget="3", targets=[])["missing"] == []
    assert _check(stored=True, spent=2.5, budget="")["missing"] == []
    assert _check(None, stored=True, spent=2.5, budget="2.5")["missing"] == [
        "test the model",
        "raise the budget",
    ]


@pytest.mark.parametrize(("rate", "valid"), [("0.1", True), ("1000", True), ("0.09", False)])
def test_the_rate_limit_has_the_limits_of_the_scan(rate: str, valid: bool) -> None:
    assert _check(rate_limit=rate)["rate_ok"] is valid


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"name": " "}, "Needs a name."),
        ({"name": "-admin"}, "The name may have letters, digits, dots, - and _."),
        ({"name": "shell"}, "There is another account named shell."),
        ({"has_secret": False}, "Needs a password, a header or a cookie."),
        ({"padded": True}, "The password starts or ends with a space."),
        (
            {"session_check_url": "app.example.com"},
            "The page only this account sees must start with http:// or https://.",
        ),
        (
            {"session_check_contains": "Admin"},
            "The text to look for needs the page only this account sees.",
        ),
    ],
)
def test_what_an_account_still_needs(change: dict[str, Any], problem: str) -> None:
    found = _check(accounts=[{**ACCOUNT, **change}], given_accounts=["shell"])
    assert found["accounts"] == [[problem]]
    assert found["missing"] == ["complete the test accounts"]


def test_accounts_of_the_command_line_count_towards_the_limit() -> None:
    given = [f"given{number}" for number in range(20)]
    assert _check(given_accounts=given)["missing"] == []
    assert _check(given_accounts=given, accounts=[ACCOUNT])["missing"] == [
        "complete the test accounts"
    ]


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"name": ""}, "Needs a name."),
        ({"name": "api key"}, "The name may have letters, digits, dots, - and _."),
        ({"name": "shell"}, "There is another secret named shell."),
        ({"has_value": False}, "Needs a value."),
        ({"padded": True}, "The value starts or ends with a space."),
    ],
)
def test_what_a_secret_still_needs(change: dict[str, Any], problem: str) -> None:
    secret = {"name": "api_key", "has_value": True, **change}
    assert _check(secrets=[secret], given_secrets=["shell"])["secrets"] == [[problem]]


async def test_the_page_asks_while_a_model_is_tested(page: _Start) -> None:  # noqa: F811
    tab = await page.tab()
    question = {"connection": TESTED, "targets": LAUNCH["targets"]}
    before = await _command(tab, "setup.check", question)
    assert before["result"]["missing"] == ["test the model"]
    page.setup.phase = "listing"
    assert (await _command(tab, "setup.check", question))["ok"]
    page.setup.phase = "idle"
    await page.connect(tab)
    after = await _command(tab, "setup.check", question)
    assert (after["result"]["tested"], after["result"]["missing"]) == (True, [])
    refused = await _command(tab, "setup.check", {"connection": 5, "targets": []})
    assert "connection must be an object" in refused["error"]["message"]


async def test_a_start_with_an_unknown_option_is_refused(page: _Start) -> None:  # noqa: F811
    tab = await page.tab()
    await page.connect(tab)
    answer = await _command(tab, "setup.launch", {**LAUNCH, "rate_limits": 5})
    assert answer["error"]["message"] == "Unknown option: rate_limits"
    answer = await _command(
        tab, "setup.launch", {"connection": TESTED, "resume": "old", "targets": ["x"]}
    )
    assert answer["error"]["message"] == "Unknown option: targets"
    assert not page.scan.started.is_set()


async def test_typed_accounts_are_not_taken_for_given_ones(page: _Start) -> None:  # noqa: F811
    tab = await page.tab()
    await page.connect(tab)
    # As during a start, which a page that reconnects can ask in the middle of.
    typed = AuthProfile(name="admin", role="admin", password="x")  # noqa: S106
    page.setup._session.args.auth_profiles = [typed]
    question = {"connection": TESTED, "targets": LAUNCH["targets"], "accounts": [ACCOUNT]}
    answer = await _command(tab, "setup.check", question)
    assert answer["result"]["missing"] == []
