from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from litellm.types.utils import CallTypes

from strix.llm import anthropic_wif


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _clean_wif_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_FEDERATION_RULE_ID",
        "ANTHROPIC_ORGANIZATION_ID",
        "ANTHROPIC_SERVICE_ACCOUNT_ID",
        "ANTHROPIC_WORKSPACE_ID",
        "ANTHROPIC_FEDERATION_WORKSPACE_ID",
        "ANTHROPIC_ID_TOKEN_FILE",
        "ANTHROPIC_IDENTITY_TOKEN_FILE",
        "ANTHROPIC_ID_TOKEN",
        "ANTHROPIC_IDENTITY_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "ANTHROPIC_OIDC_AUDIENCE",
    ):
        monkeypatch.delenv(name, raising=False)


def _set_federation_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_FEDERATION_RULE_ID", "fdrl_test")
    monkeypatch.setenv("ANTHROPIC_ORGANIZATION_ID", "org_test")
    monkeypatch.setenv("ANTHROPIC_SERVICE_ACCOUNT_ID", "svac_test")
    monkeypatch.setenv("ANTHROPIC_WORKSPACE_ID", "wrkspc_test")


def test_is_configured_checks_federation_vars_and_oidc_source(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert not anthropic_wif.is_configured()
    _set_federation_env(monkeypatch)
    assert not anthropic_wif.is_configured()

    token_file = tmp_path / "token"
    token_file.write_text("jwt-1\n", encoding="utf-8")
    monkeypatch.setenv("ANTHROPIC_ID_TOKEN_FILE", str(token_file))
    assert anthropic_wif.is_configured()

    monkeypatch.delenv("ANTHROPIC_ID_TOKEN_FILE")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.example/token")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "gh-req-token")
    assert anthropic_wif.is_configured()

    monkeypatch.delenv("ANTHROPIC_WORKSPACE_ID")
    assert not anthropic_wif.is_configured()
    monkeypatch.setenv("ANTHROPIC_FEDERATION_WORKSPACE_ID", "wrkspc_fallback")
    assert anthropic_wif.is_configured()


@pytest.mark.asyncio
async def test_read_oidc_assertion_file_and_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    token_file = tmp_path / "token"
    token_file.write_text("  k8s-jwt-v1  \n", encoding="utf-8")
    monkeypatch.setenv("ANTHROPIC_ID_TOKEN_FILE", str(token_file))
    assert await anthropic_wif.read_oidc_assertion() == "k8s-jwt-v1"

    token_file.write_text("   \n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="is empty"):
        await anthropic_wif.read_oidc_assertion()

    monkeypatch.setenv("ANTHROPIC_ID_TOKEN_FILE", str(tmp_path / "missing"))
    with pytest.raises(RuntimeError, match="could not read"):
        await anthropic_wif.read_oidc_assertion()


@pytest.mark.asyncio
async def test_read_oidc_assertion_github_actions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.example/token?foo=1")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "gh-bearer")
    monkeypatch.setenv("ANTHROPIC_OIDC_AUDIENCE", "https://api.anthropic.com")

    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"value": "gh-oidc-jwt"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assertion = await anthropic_wif.read_oidc_assertion(client=client)

    assert assertion == "gh-oidc-jwt"
    assert "audience=https%3A%2F%2Fapi.anthropic.com" in seen["url"]
    assert "foo=1" in seen["url"]
    assert seen["auth"] == "Bearer gh-bearer"


@pytest.mark.asyncio
async def test_token_manager_exchanges_caches_and_refreshes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _set_federation_env(monkeypatch)
    token_file = tmp_path / "token"
    token_file.write_text("jwt-v1", encoding="utf-8")
    monkeypatch.setenv("ANTHROPIC_ID_TOKEN_FILE", str(token_file))

    calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(
            {
                "url": str(request.url),
                "beta": request.headers.get("anthropic-beta"),
                "body": request.read().decode("utf-8"),
            }
        )
        return httpx.Response(
            200,
            json={
                "access_token": f"sk-ant-oat01-token-{len(calls)}",
                "token_type": "bearer",
                "expires_in": 3600,
            },
        )

    manager = anthropic_wif.AnthropicWifTokenManager()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        t1, t2 = await asyncio.gather(
            manager.get_token(client=client),
            manager.get_token(client=client),
        )
        assert t1 == "sk-ant-oat01-token-1"
        assert t2 == "sk-ant-oat01-token-1"
        assert len(calls) == 1
        assert calls[0]["beta"] == anthropic_wif.ANTHROPIC_OAUTH_BETA_HEADER
        assert '"assertion":"jwt-v1"' in calls[0]["body"].replace(" ", "")
        assert '"federation_rule_id":"fdrl_test"' in calls[0]["body"].replace(" ", "")

        manager._refresh_at = 0.0
        still_valid = await manager.get_token(client=client)
        assert still_valid == "sk-ant-oat01-token-1"
        assert len(calls) == 1

        token_file.write_text("jwt-v2", encoding="utf-8")
        t3 = await manager.get_token(client=client)
        assert t3 == "sk-ant-oat01-token-2"
        assert len(calls) == 2
        assert '"assertion":"jwt-v2"' in calls[1]["body"].replace(" ", "")


@pytest.mark.asyncio
async def test_token_manager_rejects_invalid_responses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_federation_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_ID_TOKEN", "jwt-inline")

    for status, payload in (
        (401, {"error": "unauthorized"}),
        (200, {"access_token": "wrong-prefix", "expires_in": 3600}),
        (200, {"access_token": "sk-ant-oat01-ok", "expires_in": 0}),
    ):
        manager = anthropic_wif.AnthropicWifTokenManager()

        def handler(
            _request: httpx.Request, s: int = status, p: dict[str, Any] = payload
        ) -> httpx.Response:
            return httpx.Response(s, json=p)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            with pytest.raises(RuntimeError):
                await manager.get_token(client=client)


@pytest.mark.asyncio
async def test_litellm_hook_injects_and_respects_static_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_federation_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_ID_TOKEN", "jwt-inline")

    manager = anthropic_wif.AnthropicWifTokenManager()
    minted = ["sk-ant-oat01-first", "sk-ant-oat01-second"]

    async def fake_get_token(*, client: httpx.AsyncClient | None = None) -> str:
        _ = client
        token = minted.pop(0)
        manager._minted_tokens.add(token)
        return token

    monkeypatch.setattr(manager, "get_token", fake_get_token)
    hook = anthropic_wif._AnthropicWifAuth(manager)

    assert (
        await hook.async_pre_call_deployment_hook(
            {"model": "openai/gpt-5.4"}, CallTypes.acompletion
        )
        is None
    )

    assert (
        await hook.async_pre_call_deployment_hook(
            {"model": "anthropic/claude-sonnet-5-5", "api_key": "sk-ant-static"},
            CallTypes.acompletion,
        )
        is None
    )

    assert (
        await hook.async_pre_call_deployment_hook(
            {"model": "anthropic/claude-sonnet-5-5", "api_base": "https://proxy.example.com"},
            CallTypes.acompletion,
        )
        is None
    )

    assert (
        await hook.async_pre_call_deployment_hook(
            {
                "model": "anthropic/claude-sonnet-5-5",
                "base_url": "https://dedupe-gateway.example.com",
            },
            CallTypes.acompletion,
        )
        is None
    )

    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "static-bearer-token")
    assert (
        await hook.async_pre_call_deployment_hook(
            {"model": "anthropic/claude-sonnet-5-5"},
            CallTypes.acompletion,
        )
        is None
    )
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN")

    updated = await hook.async_pre_call_deployment_hook(
        {"model": "anthropic/claude-sonnet-5-5", "api_base": "https://api.anthropic.com/"},
        CallTypes.acompletion,
    )
    assert updated is not None
    assert updated["api_key"] == "sk-ant-oat01-first"

    refreshed = await hook.async_pre_call_deployment_hook(
        {"model": "anthropic/claude-sonnet-5-5", "api_key": "sk-ant-oat01-first"},
        CallTypes.acompletion,
    )
    assert refreshed is not None
    assert refreshed["api_key"] == "sk-ant-oat01-second"
