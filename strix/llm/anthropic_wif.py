from __future__ import annotations

import asyncio
import logging
import math
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx
import litellm
from litellm.integrations.custom_logger import CustomLogger


if TYPE_CHECKING:
    from litellm.types.utils import CallTypes


logger = logging.getLogger(__name__)

ANTHROPIC_API_BASE = "https://api.anthropic.com"
ANTHROPIC_OAUTH_TOKEN_URL = "https://api.anthropic.com/v1/oauth/token"  # noqa: S105  # nosec B105
ANTHROPIC_OAUTH_BETA_HEADER = "oauth-2025-04-20,oidc-federation-2026-04-01"
ANTHROPIC_WIF_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ANTHROPIC_WIF_TOKEN_PREFIX = "sk-ant-oat01-"  # noqa: S105  # nosec B105
DEFAULT_REFRESH_MARGIN_SECONDS = 300.0
DEFAULT_HTTP_TIMEOUT_SECONDS = 15.0


def _env(name: str) -> str | None:
    value = os.environ.get(name, "").strip()
    return value or None


def is_anthropic_model(model: str | None) -> bool:
    if not model:
        return False
    normalized = model.strip().lower()
    for adapter in ("litellm/", "any-llm/"):
        if normalized.startswith(adapter):
            normalized = normalized[len(adapter) :]
            break
    return normalized.startswith("anthropic/")


def is_anthropic_api_base(api_base: str | None) -> bool:
    normalized = (api_base or "").strip().rstrip("/")
    return not normalized or normalized == ANTHROPIC_API_BASE


def _federation_fields() -> dict[str, str] | None:
    rule_id = _env("ANTHROPIC_FEDERATION_RULE_ID")
    org_id = _env("ANTHROPIC_ORGANIZATION_ID")
    service_account_id = _env("ANTHROPIC_SERVICE_ACCOUNT_ID")
    workspace_id = _env("ANTHROPIC_WORKSPACE_ID") or _env("ANTHROPIC_FEDERATION_WORKSPACE_ID")
    if not (rule_id and org_id and service_account_id and workspace_id):
        return None
    return {
        "federation_rule_id": rule_id,
        "organization_id": org_id,
        "service_account_id": service_account_id,
        "workspace_id": workspace_id,
    }


def _has_oidc_source() -> bool:
    if _env("ANTHROPIC_ID_TOKEN_FILE") or _env("ANTHROPIC_IDENTITY_TOKEN_FILE"):
        return True
    if _env("ANTHROPIC_ID_TOKEN") or _env("ANTHROPIC_IDENTITY_TOKEN"):
        return True
    return bool(_env("ACTIONS_ID_TOKEN_REQUEST_URL") and _env("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))


def is_configured() -> bool:
    return _federation_fields() is not None and _has_oidc_source()


def _with_audience(url: str, audience: str) -> str:
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != "audience"]
    query.append(("audience", audience))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


async def read_oidc_assertion(
    *,
    client: httpx.AsyncClient | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
) -> str:
    token_file = _env("ANTHROPIC_ID_TOKEN_FILE") or _env("ANTHROPIC_IDENTITY_TOKEN_FILE")
    if token_file:
        try:
            assertion = Path(token_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise RuntimeError(
                f"Anthropic WIF could not read OIDC token file ({token_file}): {exc}"
            ) from exc
        if not assertion:
            raise RuntimeError(f"Anthropic WIF OIDC token file ({token_file}) is empty")
        return assertion

    inline_token = _env("ANTHROPIC_ID_TOKEN") or _env("ANTHROPIC_IDENTITY_TOKEN")
    if inline_token:
        return inline_token

    request_url = _env("ACTIONS_ID_TOKEN_REQUEST_URL")
    request_token = _env("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if request_url and request_token:
        audience = _env("ANTHROPIC_OIDC_AUDIENCE")
        target_url = _with_audience(request_url, audience) if audience else request_url
        headers = {
            "Authorization": f"Bearer {request_token}",
            "Accept": "application/json",
        }
        if client is not None:
            response = await client.get(target_url, headers=headers, timeout=timeout)
        else:
            async with httpx.AsyncClient(timeout=timeout) as temp_client:
                response = await temp_client.get(target_url, headers=headers)
        if response.status_code != 200:
            raise RuntimeError(
                "Anthropic WIF could not fetch GitHub Actions OIDC token "
                f"(HTTP {response.status_code})"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise RuntimeError(
                "Anthropic WIF received invalid JSON from OIDC token endpoint"
            ) from exc
        value = payload.get("value") if isinstance(payload, dict) else None
        if not isinstance(value, str) or not value.strip():
            raise RuntimeError(
                "Anthropic WIF received empty token from GitHub Actions OIDC endpoint"
            )
        return value.strip()

    raise RuntimeError(
        "Anthropic WIF requires ANTHROPIC_ID_TOKEN_FILE, ANTHROPIC_ID_TOKEN, or GitHub Actions OIDC"
    )


class AnthropicWifTokenManager:
    def __init__(
        self,
        *,
        token_url: str = ANTHROPIC_OAUTH_TOKEN_URL,
        refresh_margin_seconds: float = DEFAULT_REFRESH_MARGIN_SECONDS,
        timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    ) -> None:
        self._token_url = token_url
        self._refresh_margin_seconds = refresh_margin_seconds
        self._timeout = timeout
        self._token: str | None = None
        self._refresh_at: float = 0.0
        self._hard_expires_at: float = 0.0
        self._last_assertion: str | None = None
        self._minted_tokens: set[str] = set()
        self._lock: asyncio.Lock | None = None

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def is_minted_token(self, token: str | None) -> bool:
        return bool(token) and token in self._minted_tokens

    def invalidate(self) -> None:
        self._token = None
        self._refresh_at = 0.0
        self._hard_expires_at = 0.0
        self._last_assertion = None

    def _is_fresh(self) -> bool:
        return self._token is not None and time.monotonic() < self._refresh_at

    def _is_unexpired(self) -> bool:
        return self._token is not None and time.monotonic() < self._hard_expires_at

    async def get_token(self, *, client: httpx.AsyncClient | None = None) -> str:
        if self._is_fresh():
            assert self._token is not None
            return self._token

        async with self._get_lock():
            if self._is_fresh():
                assert self._token is not None
                return self._token

            fields = _federation_fields()
            if fields is None:
                raise RuntimeError(
                    "Anthropic WIF requires ANTHROPIC_FEDERATION_RULE_ID, "
                    "ANTHROPIC_ORGANIZATION_ID, ANTHROPIC_SERVICE_ACCOUNT_ID, "
                    "and ANTHROPIC_WORKSPACE_ID"
                )

            assertion = await read_oidc_assertion(client=client, timeout=self._timeout)
            if self._is_unexpired() and assertion == self._last_assertion:
                assert self._token is not None
                return self._token

            body = {
                "grant_type": ANTHROPIC_WIF_GRANT_TYPE,
                "assertion": assertion,
                **fields,
            }
            headers = {
                "Content-Type": "application/json",
                "anthropic-beta": ANTHROPIC_OAUTH_BETA_HEADER,
            }
            if client is not None:
                response = await client.post(
                    self._token_url, json=body, headers=headers, timeout=self._timeout
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as temp_client:
                    response = await temp_client.post(self._token_url, json=body, headers=headers)

            if response.status_code != 200:
                raise RuntimeError(
                    f"Anthropic WIF token exchange failed (HTTP {response.status_code})"
                )

            try:
                data = response.json()
            except ValueError as exc:
                raise RuntimeError("Anthropic WIF token exchange returned invalid JSON") from exc

            if not isinstance(data, dict):
                raise RuntimeError(  # noqa: TRY004
                    "Anthropic WIF token exchange returned unexpected payload"
                )

            access_token = data.get("access_token")
            expires_in = data.get("expires_in")
            if (
                not isinstance(access_token, str)
                or not access_token.startswith(ANTHROPIC_WIF_TOKEN_PREFIX)
                or isinstance(expires_in, bool)
                or not isinstance(expires_in, (int, float))
                or not math.isfinite(expires_in)
                or expires_in <= 0
            ):
                raise RuntimeError("Anthropic WIF token exchange returned invalid token fields")

            now = time.monotonic()
            margin = min(self._refresh_margin_seconds, float(expires_in) * 0.5)
            self._token = access_token
            self._hard_expires_at = now + float(expires_in)
            self._refresh_at = self._hard_expires_at - margin
            self._last_assertion = assertion
            self._minted_tokens.add(access_token)
            logger.info("Minted Anthropic WIF token (expires_in=%ss)", int(expires_in))
            return access_token


_default_manager = AnthropicWifTokenManager()


def get_default_manager() -> AnthropicWifTokenManager:
    return _default_manager


class _AnthropicWifAuth(CustomLogger):
    def __init__(self, manager: AnthropicWifTokenManager | None = None) -> None:
        super().__init__()
        self._manager = manager or _default_manager

    def _should_inject(self, kwargs: dict[str, Any]) -> bool:
        model = kwargs.get("model")
        if not isinstance(model, str) or not is_anthropic_model(model) or not is_configured():
            return False
        if not is_anthropic_api_base(kwargs.get("api_base")) or not is_anthropic_api_base(
            kwargs.get("base_url")
        ):
            return False
        existing_key = kwargs.get("api_key")
        if existing_key and not self._manager.is_minted_token(str(existing_key)):
            return False
        env_key = _env("ANTHROPIC_API_KEY")
        if env_key and not self._manager.is_minted_token(env_key):
            return False
        return not _env("ANTHROPIC_AUTH_TOKEN")

    async def async_pre_call_deployment_hook(
        self, kwargs: dict[str, Any], call_type: CallTypes | None
    ) -> dict[str, Any] | None:
        _ = call_type
        if not self._should_inject(kwargs):
            return None

        token = await self._manager.get_token()
        request = kwargs.copy()
        request["api_key"] = token
        request.setdefault("api_base", ANTHROPIC_API_BASE)
        request["anthropic_disable_workload_identity_federation"] = True
        return request


_hook_instance = _AnthropicWifAuth()


def install_wif_hook() -> None:
    litellm.logging_callback_manager.add_litellm_callback(_hook_instance)
