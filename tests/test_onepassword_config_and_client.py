"""Tests for 1Password settings, env stripping, binary resolution, and host op client."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from agents.sandbox.manifest import Environment, Manifest

from strix.config import claude_code, loader
from strix.config.settings import OnePasswordSettings, Settings
from strix.credentials.config import (
    OnePasswordConfigError,
    resolve_op_binary,
    validate_onepassword_settings,
)
from strix.credentials.op_client import (
    OnePasswordAuthError,
    OnePasswordClient,
    OnePasswordError,
    OnePasswordNotFoundError,
    OnePasswordRateLimitError,
    OnePasswordTimeoutError,
    OnePasswordVaultDeniedError,
    parse_secret_reference,
)
from strix.credentials.redactor import get_global_redactor, reset_global_redactor
from strix.runtime.docker_client import StrixDockerSandboxClient


FAKE_OP_SCRIPT = Path(__file__).parent / "fixtures" / "fake_op.py"


@pytest.fixture(autouse=True)
def _clean_redactor() -> Any:
    reset_global_redactor()
    yield
    reset_global_redactor()


def _make_fake_op_wrapper(
    tmp_path: Path,
    state: dict[str, Any],
    *,
    log_path: Path | None = None,
) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    state_file = tmp_path / "fake_op_state.json"
    state_file.write_text(json.dumps(state), encoding="utf-8")
    wrapper = tmp_path / "op"
    log_export = f'export FAKE_OP_LOG="{log_path}"\n' if log_path is not None else ""
    wrapper.write_text(
        "#!/bin/sh\n"
        f'export FAKE_OP_STATE="{state_file}"\n'
        f"{log_export}"
        f'exec "{sys.executable}" "{FAKE_OP_SCRIPT}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def _sample_state() -> dict[str, Any]:
    return {
        "expected_token": "ops_fixture_token_9999",
        "vaults": [
            {"id": "v_test", "name": "Strix Test"},
            {"id": "v_prod", "name": "Production"},
        ],
        "items": [
            {
                "id": "item_admin",
                "title": "Staging Admin",
                "vault": {"id": "v_test", "name": "Strix Test"},
                "category": "LOGIN",
                "urls": [
                    {
                        "label": "website",
                        "primary": True,
                        "href": "https://staging.example.com/login",
                    }
                ],
                "tags": ["staging", "admin"],
                "otp": "482913",
                "fields": [
                    {
                        "id": "username",
                        "type": "STRING",
                        "purpose": "USERNAME",
                        "label": "username",
                        "value": "admin@staging.example.com",
                    },
                    {
                        "id": "password",
                        "type": "CONCEALED",
                        "purpose": "PASSWORD",
                        "label": "password",
                        "value": "Sup3r!S3cr3t/Pass+==",
                    },
                    {
                        "id": "totp",
                        "type": "OTP",
                        "label": "one-time password",
                        "totp": "482913",
                    },
                    {
                        "id": "passkey",
                        "type": "PASSKEY",
                        "purpose": "PASSKEY",
                        "label": "passkey",
                    },
                ],
            },
            {
                "id": "item_prod",
                "title": "Prod Secret",
                "vault": {"id": "v_prod", "name": "Production"},
                "category": "LOGIN",
                "urls": [{"href": "https://prod.example.com"}],
                "fields": [
                    {
                        "id": "password",
                        "type": "CONCEALED",
                        "purpose": "PASSWORD",
                        "label": "password",
                        "value": "ProdOnlySecretValue",
                    }
                ],
            },
        ],
    }


# --------------------------------------------------------------------------- #
# Settings & env stripping
# --------------------------------------------------------------------------- #


def test_settings_disabled_by_default() -> None:
    cfg = OnePasswordSettings()
    assert not cfg.is_enabled
    assert cfg.allowed_vaults == ()
    assert validate_onepassword_settings(cfg) is None


def test_settings_enabled_by_token_or_flag_and_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_abc123456")
    # A token alone (exported for other tools) does not turn the integration on.
    assert not OnePasswordSettings().is_enabled
    assert validate_onepassword_settings(OnePasswordSettings()) is None
    monkeypatch.setenv("STRIX_OP_VAULTS", "Research")
    cfg = OnePasswordSettings()
    assert cfg.is_enabled
    assert "ops_abc123456" not in repr(cfg)

    monkeypatch.setenv("STRIX_OP_ENABLED", "false")
    assert not OnePasswordSettings().is_enabled

    monkeypatch.delenv("OP_SERVICE_ACCOUNT_TOKEN")
    monkeypatch.setenv("STRIX_OP_ENABLED", "true")
    assert OnePasswordSettings().is_enabled


def test_settings_vault_allowlist_parsing_and_requirement(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake_bin = _make_fake_op_wrapper(tmp_path, _sample_state())
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_abc123456")
    monkeypatch.setenv("STRIX_OP_BIN", str(fake_bin))

    # Explicitly enabled without STRIX_OP_VAULTS must fail validation.
    monkeypatch.setenv("STRIX_OP_ENABLED", "true")
    with pytest.raises(OnePasswordConfigError, match="STRIX_OP_VAULTS"):
        validate_onepassword_settings(OnePasswordSettings())

    monkeypatch.setenv("STRIX_OP_VAULTS", " Strix Test , v_other , Strix Test , ")
    cfg = OnePasswordSettings()
    assert cfg.allowed_vaults == ("Strix Test", "v_other")
    assert validate_onepassword_settings(cfg) == fake_bin


def test_settings_missing_token_when_explicitly_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_OP_ENABLED", "true")
    monkeypatch.setenv("STRIX_OP_VAULTS", "Strix Test")
    with pytest.raises(OnePasswordConfigError, match="OP_SERVICE_ACCOUNT_TOKEN"):
        validate_onepassword_settings(OnePasswordSettings(), check_binary=False)


def test_resolve_op_binary_errors_on_bad_explicit_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_OP_BIN", "/nonexistent/path/to/op")
    with pytest.raises(OnePasswordConfigError, match="STRIX_OP_BIN"):
        resolve_op_binary(OnePasswordSettings())


def test_claude_code_worker_env_strips_op_token_and_vars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_must_never_leak")
    monkeypatch.setenv("OP_CONNECT_TOKEN", "connect_must_never_leak")
    monkeypatch.setenv("OP_CUSTOM_VAR", "also_stripped")
    monkeypatch.setenv("STRIX_OP_VAULTS", "Strix Test")
    monkeypatch.setenv("STRIX_OP_ENABLED", "true")

    env = claude_code.worker_env(Settings())
    assert "OP_SERVICE_ACCOUNT_TOKEN" not in env
    assert "OP_CONNECT_TOKEN" not in env
    assert "OP_CUSTOM_VAR" not in env
    assert "STRIX_OP_VAULTS" not in env
    assert "STRIX_OP_ENABLED" not in env


def test_persist_current_never_writes_op_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg_path = tmp_path / "cli-config.json"
    loader.apply_config_override(cfg_path)
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_host_only_token")
    monkeypatch.setenv("STRIX_OP_VAULTS", "Strix Test")

    loader.persist_current()
    stored = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert "OP_SERVICE_ACCOUNT_TOKEN" not in stored["env"]
    assert stored["env"]["STRIX_OP_VAULTS"] == "Strix Test"


@pytest.mark.asyncio
async def test_docker_sandbox_client_strips_op_env() -> None:
    docker_sdk = MagicMock()
    docker_sdk.images.get.return_value = MagicMock()
    created_kwargs: dict[str, Any] = {}

    def _capture_create(**kwargs: Any) -> MagicMock:
        created_kwargs.update(kwargs)
        container = MagicMock()
        container.short_id = "abc123"
        return container

    docker_sdk.containers.create.side_effect = _capture_create
    client = StrixDockerSandboxClient(docker_client=docker_sdk)
    manifest = Manifest(
        entries={},
        environment=Environment(
            value={
                "PYTHONUNBUFFERED": "1",
                "OP_SERVICE_ACCOUNT_TOKEN": "ops_leak",
                "OP_SESSION_MY": "sess_leak",
                "STRIX_OP_VAULTS": "Strix Test",
            }
        ),
    )

    await client._create_container("strix-test:latest", manifest=manifest)
    env = created_kwargs["environment"]
    assert env == {"PYTHONUNBUFFERED": "1"}


# --------------------------------------------------------------------------- #
# Secret reference parsing
# --------------------------------------------------------------------------- #


def test_parse_secret_reference_valid_and_invalid() -> None:
    ref3 = parse_secret_reference("op://Strix Test/Staging Admin/password")
    assert (ref3.vault, ref3.item, ref3.section, ref3.field, ref3.query) == (
        "Strix Test",
        "Staging Admin",
        None,
        "password",
        None,
    )
    ref4 = parse_secret_reference("op://Strix Test/Staging Admin/API/token?attribute=otp")
    assert (ref4.vault, ref4.item, ref4.section, ref4.field, ref4.query) == (
        "Strix Test",
        "Staging Admin",
        "API",
        "token",
        "attribute=otp",
    )

    for bad in (
        "http://vault/item/field",
        "op://vault/only_two",
        "op://vault/../field",
        "op://vault/item/field\nnewline",
    ):
        with pytest.raises(ValueError):
            parse_secret_reference(bad)


# --------------------------------------------------------------------------- #
# Host-side op client
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_op_client_lists_only_allowed_vaults_and_caches_metadata_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    log_path = tmp_path / "op_calls.jsonl"
    fake_bin = _make_fake_op_wrapper(tmp_path, _sample_state(), log_path=log_path)
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_fixture_token_9999")
    monkeypatch.setenv("STRIX_OP_VAULTS", "Strix Test")
    monkeypatch.setenv("STRIX_OP_BIN", str(fake_bin))

    client = OnePasswordClient(OnePasswordSettings())
    vaults = await client.list_vaults()
    assert [(v.id, v.name) for v in vaults] == [("v_test", "Strix Test")]

    items = await client.list_items()
    assert len(items) == 1
    meta = items[0]
    assert meta.id == "item_admin"
    assert meta.title == "Staging Admin"
    assert meta.urls == ("https://staging.example.com/login",)
    assert meta.has_totp is True
    assert meta.has_passkey is True

    # No secret value appears anywhere in metadata or serialized dict.
    serialized = json.dumps(meta.to_dict())
    assert "Sup3r!S3cr3t/Pass+==" not in serialized
    assert "482913" not in serialized
    assert "admin@staging.example.com" not in serialized

    calls_after_first = len(log_path.read_text(encoding="utf-8").splitlines())
    # Second list_items hits metadata cache (zero additional subprocess calls).
    assert await client.list_items(query="staging") == items
    assert await client.list_items(query="nonexistent") == []
    assert len(log_path.read_text(encoding="utf-8").splitlines()) == calls_after_first

    # Secret reads are NEVER cached and register values with the global redactor.
    vals1 = await client.fetch_fields(meta, ["username", "password"])
    calls_after_read1 = len(log_path.read_text(encoding="utf-8").splitlines())
    assert calls_after_read1 == calls_after_first + 1
    assert vals1["password"] == "Sup3r!S3cr3t/Pass+=="  # noqa: S105

    vals2 = await client.fetch_fields(meta, ["password"])
    calls_after_read2 = len(log_path.read_text(encoding="utf-8").splitlines())
    assert calls_after_read2 == calls_after_read1 + 1
    assert vals2["password"] == "Sup3r!S3cr3t/Pass+=="  # noqa: S105

    # TOTP is also never cached and registers with redactor.
    otp1 = await client.get_totp(meta)
    otp2 = await client.get_totp(meta)
    assert otp1 == otp2 == "482913"
    assert len(log_path.read_text(encoding="utf-8").splitlines()) == calls_after_read2 + 2

    redactor = get_global_redactor()
    assert "Sup3r!S3cr3t/Pass+==" not in redactor.redact_text("pw=Sup3r!S3cr3t/Pass+==")
    assert "482913" not in redactor.redact_text("otp=482913")
    assert "ops_fixture_token_9999" not in redactor.redact_text("tok=ops_fixture_token_9999")


@pytest.mark.asyncio
async def test_op_client_rejects_disallowed_vault_and_native_passkey(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake_bin = _make_fake_op_wrapper(tmp_path, _sample_state())
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_fixture_token_9999")
    monkeypatch.setenv("STRIX_OP_VAULTS", "Strix Test")
    monkeypatch.setenv("STRIX_OP_BIN", str(fake_bin))

    client = OnePasswordClient(OnePasswordSettings())
    with pytest.raises(OnePasswordVaultDeniedError, match="Production"):
        await client.list_items(vault="Production")

    with pytest.raises(OnePasswordVaultDeniedError, match="Production"):
        await client.read_reference(parse_secret_reference("op://Production/Prod Secret/password"))

    meta = await client.get_item_metadata("Staging Admin")
    with pytest.raises(OnePasswordError, match="PASSKEY"):
        await client.fetch_fields(meta, ["passkey"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stderr", "expected_exc", "expected_substr"),
    [
        (
            "[ERROR] 403 Forbidden: Service Account Deleted",
            OnePasswordAuthError,
            "deleted",
        ),
        (
            "[ERROR] 401 Unauthorized: invalid token",
            OnePasswordAuthError,
            "authentication failed",
        ),
        (
            "[ERROR] 403 Forbidden: insufficient permissions",
            OnePasswordAuthError,
            "permission",
        ),
        (
            "[ERROR] 429 Too Many Requests: rate limit exceeded",
            OnePasswordRateLimitError,
            "rate limit",
        ),
        (
            '[ERROR] "Missing" isn\'t an item in vault "Strix Test"',
            OnePasswordNotFoundError,
            "Missing",
        ),
    ],
)
async def test_op_client_error_mapping(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    stderr: str,
    expected_exc: type[OnePasswordError],
    expected_substr: str,
) -> None:
    state = {"error": {"code": 1, "stderr": stderr}}
    fake_bin = _make_fake_op_wrapper(tmp_path, state)
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_bad_token")
    monkeypatch.setenv("STRIX_OP_VAULTS", "Strix Test")
    monkeypatch.setenv("STRIX_OP_BIN", str(fake_bin))

    client = OnePasswordClient(OnePasswordSettings())
    with pytest.raises(expected_exc) as exc_info:
        await client.list_vaults()
    assert expected_substr.lower() in str(exc_info.value).lower()


@pytest.mark.asyncio
async def test_op_client_timeout_and_invalid_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    slow_bin = _make_fake_op_wrapper(tmp_path / "slow", {"sleep": 2.0, "vaults": []})
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_token_1234")
    monkeypatch.setenv("STRIX_OP_VAULTS", "Strix Test")
    monkeypatch.setenv("STRIX_OP_BIN", str(slow_bin))
    monkeypatch.setenv("STRIX_OP_TIMEOUT", "0.2")

    slow_client = OnePasswordClient(OnePasswordSettings())
    with pytest.raises(OnePasswordTimeoutError, match="timed out"):
        await slow_client.list_vaults()

    bad_json_bin = _make_fake_op_wrapper(tmp_path / "bad", {"raw_stdout": "not-json"})
    monkeypatch.setenv("STRIX_OP_BIN", str(bad_json_bin))
    monkeypatch.setenv("STRIX_OP_TIMEOUT", "5")
    bad_client = OnePasswordClient(OnePasswordSettings())
    with pytest.raises(OnePasswordError, match="non-JSON"):
        await bad_client.list_vaults()
