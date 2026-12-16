"""Secrets found in the target never reach the model or a report in full."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING

import pytest

from strix.core.found_secrets import (
    MAX_FOUND,
    capture,
    fingerprint,
    redact_data_for_report,
    redact_for_report,
)
from strix.core.secrets_vault import SecretVault, get_vault


if TYPE_CHECKING:
    from collections.abc import Iterator


# Synthetic values in the real formats; none of them is a live credential.
_AWS_ID = "AKIA" + "Q3EXAMPLE7XQ2ABC"
_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
_GITHUB = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
_STRIPE = "sk_live_" + "51Habcdefghijklmnopqrstuvwx"
_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n"
    "-----END RSA PRIVATE KEY-----"
)


@pytest.fixture(autouse=True)
def vault() -> Iterator[SecretVault]:
    shared = get_vault()
    shared.clear()
    yield shared
    shared.clear()


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        (_AWS_ID, "aws_access_key"),
        (_GITHUB, "github_token"),
        (_STRIPE, "stripe_live_key"),
        (_PEM, "private_key"),
    ],
)
def test_a_found_secret_reaches_the_model_only_as_a_placeholder(
    vault: SecretVault, value: str, kind: str
) -> None:
    shown = vault.mask(capture(f"config dump:\n{value}\nend"))

    assert value not in shown
    assert f"{{{{secret:found.{kind}.1}}}}" in shown
    assert fingerprint(value) in shown
    assert vault.resolve("secret", f"found.{kind}.1") == value


def test_aws_secret_key_is_captured_only_next_to_its_name(vault: SecretVault) -> None:
    shown = vault.mask(capture(f'aws_secret_access_key = "{_AWS_SECRET}"\nsha: {"a" * 40}'))

    assert _AWS_SECRET not in shown
    assert "{{secret:found.aws_secret_key.1}}" in shown
    assert "a" * 40 in shown


def test_json_escaped_private_key_is_captured(vault: SecretVault) -> None:
    service_account = json.dumps({"type": "service_account", "private_key": _PEM + "\n"})

    shown = vault.mask(capture(service_account))

    assert "MIIEowIBAAKCAQEA" not in shown
    assert "found.private_key.1" in shown


def test_a_private_key_cut_off_by_output_bounding_is_redacted() -> None:
    shown = capture("log line\n" + _PEM.split("\n-----END", maxsplit=1)[0])

    assert "MIIEowIBAAKCAQEA" not in shown
    assert "[truncated private key redacted]" in shown


def test_the_same_secret_keeps_its_name_and_is_announced_once(vault: SecretVault) -> None:
    first = capture(f"token {_GITHUB}")
    second = capture(f"again {_GITHUB}")

    assert "[strix: stored a found github_token" in first
    assert "[strix:" not in second
    assert vault.names() == ["found.github_token.1"]


@pytest.mark.parametrize(
    "harmless",
    [
        "commit 3f1bf575830745935d8102aadcf70de66e4c3df1",
        "id 550e8400-e29b-41d4-a716-446655440000",
        "digest " + "ab" * 32,
        "password=' OR 1=1--",
        "data:image/png;base64," + "iVBORw0KGgo" * 20,
    ],
)
def test_ordinary_output_is_left_alone(vault: SecretVault, harmless: str) -> None:
    assert capture(harmless) == harmless
    assert vault.names() == []


def test_beyond_the_cap_a_secret_is_redacted_not_stored(vault: SecretVault) -> None:
    for n in range(MAX_FOUND):
        vault.register_found("x", f"value-{n:04d}-abcdef", "d", limit=MAX_FOUND)

    shown = capture(f"key {_GITHUB}")

    assert _GITHUB not in shown
    assert "[redacted github_token:" in shown
    assert len(vault.names()) == MAX_FOUND


def test_placeholders_resolve_in_a_shell_command(vault: SecretVault) -> None:
    capture(f"token {_GITHUB}")

    command = vault.substitute_shell(
        "curl -H 'Authorization: token {{secret:found.github_token.1}}' https://t"
    )

    assert _GITHUB in command


def test_reports_show_the_partial_form_kind_and_fingerprint() -> None:
    capture(f"found {_AWS_ID}")
    finding = f"Hardcoded key {_AWS_ID} in config.js, also as {{{{secret:found.aws_access_key.1}}}}"

    report = redact_for_report(finding)

    assert _AWS_ID not in report
    assert "{{secret:found" not in report
    assert f"AKIA…ABC (aws_access_key, {fingerprint(_AWS_ID)})" in report


def test_reports_redact_signed_jwts_and_secret_assignments() -> None:
    signed = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.Qm9n1x2LkY5z8WvUaR3s0TtPqNcE4hJ6oD7fGiK9"
    unsigned = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9."
    text = (
        f"session {signed}\nforged {unsigned}\nDB_PASSWORD=Sup3rS3cretValue\n"
        "API_TOKEN={{secret:alice.token}}\npassword=' OR 1=1--"
    )

    report = redact_for_report(text)

    assert signed not in report
    assert "(signed JWT, redacted)" in report
    assert unsigned in report
    assert "Sup3rS3cretValue" not in report
    assert "DB_PASSWORD=[redacted, 16 chars]" in report
    assert "API_TOKEN={{secret:alice.token}}" in report
    assert "password=' OR 1=1--" in report


def test_report_redaction_keeps_json_valid() -> None:
    capture(f"found {_GITHUB}")
    payload = json.dumps({"evidence": f"token {_GITHUB}", "env": "AWS_SECRET=abcdefgh12345678"})

    parsed = json.loads(redact_for_report(payload))

    assert _GITHUB not in parsed["evidence"]
    assert parsed["env"] == "AWS_SECRET=[redacted, 16 chars]"


def test_nested_report_data_is_redacted() -> None:
    capture(f"found {_STRIPE}")

    data = redact_data_for_report({"runs": [{"results": [{"message": {"text": _STRIPE}}]}]})

    assert _STRIPE not in json.dumps(data)


def test_a_bare_key_header_in_source_code_is_left_alone() -> None:
    source = 'PEM_HEADER = "-----BEGIN PRIVATE KEY-----"\nnext_line = parse(data)\n'

    assert capture(source) == source
    assert redact_for_report(source) == source


def test_a_truncated_key_in_json_keeps_the_json_valid() -> None:
    payload = json.dumps({"evidence": _PEM.split("\n-----END", maxsplit=1)[0], "next": "kept"})

    parsed = json.loads(redact_for_report(payload))

    assert "MIIEowIBAAKCAQEA" not in parsed["evidence"]
    assert parsed["next"] == "kept"


def test_a_secret_the_user_vaulted_keeps_its_name(vault: SecretVault) -> None:
    vault.register("aws", _AWS_ID)

    shown = vault.mask(capture(f"echo {_AWS_ID}"))

    assert "{{secret:aws}}" in shown
    assert "found." not in shown


def test_assignment_redaction_is_linear_and_skips_prose() -> None:
    started = time.monotonic()
    redact_for_report("TOKEN" * 40000)
    assert time.monotonic() - started < 2

    assert redact_for_report("PASSWORD: Required") == "PASSWORD: Required"
    quoted = json.dumps({"DB_PASSWORD": "Sup3rS3cretValue"})
    assert "Sup3rS3cretValue" not in redact_for_report(quoted)


def test_slack_doc_placeholders_are_not_vaulted(vault: SecretVault) -> None:
    capture("export SLACK_BOT=xoxb-your-token-here-please")

    assert vault.names() == []


def test_a_database_url_keeps_user_and_host_but_vaults_the_password(vault: SecretVault) -> None:
    shown = vault.mask(capture("DATABASE_URL=postgres://shop:Pg-s3cret-42@db.internal:5432/shop"))

    assert "Pg-s3cret-42" not in shown
    assert "postgres://shop:{{secret:found.db_password.1}}@db.internal:5432/shop" in shown


def test_a_signing_secret_in_config_is_vaulted(vault: SecretVault) -> None:
    shown = vault.mask(capture('module.exports = { jwtSecret: "s3cr3t-signing-key" }'))

    assert "s3cr3t-signing-key" not in shown
    assert "found.signing_secret.1" in shown


def test_reports_redact_quoted_credentials_but_not_payloads() -> None:
    text = (
        '{"apiKey": "live_9f8e7d6c5b4a", "password": "\' OR 1=1--", '
        '"pwd": "short", user: \'admin\'}'
    )

    report = redact_for_report(text)

    assert "live_9f8e7d6c5b4a" not in report
    assert '"apiKey": "[redacted, 17 chars]"' in report
    assert "' OR 1=1--" in report
    assert '"pwd": "short"' in report


@pytest.mark.parametrize(
    "text",
    [
        "DATABASE_URL=postgres://user:password@localhost:5432/app",
        "postgres://postgres:postgres@db:5432/postgres and more text",
        'config = { jwtSecret: "your-jwt-secret-here", other: 1 }',
        "REDIS_URL=redis://:${REDIS_PASSWORD}@cache:6379/0",
    ],
)
def test_placeholder_values_in_sample_configs_stay_visible(vault: SecretVault, text: str) -> None:
    assert vault.mask(capture(text)) == text


def test_a_redis_url_without_a_user_is_captured(vault: SecretVault) -> None:
    shown = vault.mask(capture("REDIS_URL=redis://:Rd7-kQ2m-x9Lp@cache:6379/0"))

    assert "Rd7-kQ2m-x9Lp" not in shown
