"""Sign-ins the start page can run and end: AWS SSO and the ChatGPT subscription.

Both sign-ins end in the browser of the user. The page only shows the address, and the code if
there is one.
The tokens go where the ``aws`` command line and ``strix auth`` keep them.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import threading
import webbrowser
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple, cast
from urllib.parse import urlencode, urlsplit

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import Session
from botocore.utils import JSONFileCache, SSOTokenLoader

from strix.config import codex
from strix.interface.auth_cli import (
    _finish,  # pyright: ignore[reportPrivateUsage]
    _try_start_callback_server,  # pyright: ignore[reportPrivateUsage]
)
from strix.interface.branding import command


if TYPE_CHECKING:
    from collections.abc import Callable


logger = logging.getLogger(__name__)

_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
_DEFAULT_SCOPE = "sso:account:access"
_CHATGPT_TIMEOUT = 300.0
_AWS_TIMEOUT = 600.0
_AWS_CALLBACK_PATH = "/oauth/callback"


class SsoConfig(NamedTuple):
    start_url: str
    region: str
    # Profiles without an sso-session section keep their token under the start URL.
    session_name: str | None
    scopes: list[str]


def read_aws_config(profile: str | None = None) -> dict[str, Any]:
    return cast("dict[str, Any]", cast("Any", Session(profile=profile)).full_config)


def sso_config(config: dict[str, Any], profile: str) -> SsoConfig | None:
    """The SSO settings behind a profile, also through ``source_profile``."""
    profiles: dict[str, dict[str, Any]] = config.get("profiles", {})
    seen: set[str] = set()
    while profile in profiles and profile not in seen:
        seen.add(profile)
        section = profiles[profile]
        name = section.get("sso_session")
        found = config.get("sso_sessions", {}).get(name, {}) if name else section
        if found.get("sso_start_url") and found.get("sso_region"):
            scopes = str(found.get("sso_registration_scopes") or _DEFAULT_SCOPE)
            return SsoConfig(
                start_url=found["sso_start_url"],
                region=found["sso_region"],
                session_name=name,
                scopes=[scope.strip() for scope in scopes.split(",") if scope.strip()],
            )
        profile = str(section.get("source_profile", ""))
    return None


def _oidc_client(profile: str, region: str) -> Any:
    return _unsigned_client("sso-oidc", profile, region)


def _sso_client(profile: str, region: str) -> Any:
    return _unsigned_client("sso", profile, region)


def _unsigned_client(service: str, profile: str, region: str) -> Any:
    config = Config(
        region_name=region,
        signature_version=UNSIGNED,
        connect_timeout=5,
        read_timeout=10,
        retries={"max_attempts": 2},
    )
    return cast("Any", Session(profile=profile)).create_client(service, config=config)


def _token_cache() -> Any:
    return JSONFileCache(str(Path.home() / ".aws" / "sso" / "cache"))


def _timestamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def open_in_browser(url: str) -> None:
    """Open the address without waiting: a text-mode browser blocks until it is closed."""
    threading.Thread(target=_open_url, args=(url,), daemon=True).start()


def _open_url(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:  # noqa: BLE001 - the address is shown as well
        logger.debug("could not open the browser", exc_info=True)


async def sign_in_to_aws(
    profile: str, show: Callable[[str, str], None], *, opens: bool, device_code: bool = False
) -> None:
    """Sign in with PKCE, which only a browser on this machine can complete.

    A device code works from anywhere, so somebody else can start such a sign-in and
    send the code to a victim. It is left for browsers elsewhere and, as in the AWS CLI,
    for profiles without an sso-session. A refused sign-in never falls back to it.
    """
    try:
        sso = sso_config(await asyncio.to_thread(read_aws_config, profile), profile)
        if sso is None:
            raise ValueError(f"The AWS profile '{profile}' has no SSO settings")
        client = await asyncio.to_thread(_oidc_client, profile, sso.region)
        if sso.session_name and opens and not device_code:
            token = await _browser_sign_in(client, sso, show)
        else:
            token = await _device_sign_in(client, sso, show, opens=opens)
    except ClientError as exc:
        error = cast("dict[str, str]", cast("Any", exc).response.get("Error", {}))
        raise ValueError(
            f"AWS refused the sign-in: {error.get('Message') or error.get('Code')}"
        ) from None
    except BotoCoreError as exc:
        raise ValueError(f"AWS sign-in failed: {exc}") from None
    loader = cast("Any", SSOTokenLoader(cache=_token_cache()))
    await asyncio.to_thread(loader.save_token, sso.start_url, token, sso.session_name)


async def _browser_sign_in(
    client: Any, sso: SsoConfig, show: Callable[[str, str], None]
) -> dict[str, Any]:
    """The authorization code flow with PKCE, with the requests the AWS CLI sends."""
    state = codex.create_state()
    server = _try_start_callback_server(0, _AWS_CALLBACK_PATH, state)
    if server is None:
        raise ValueError("No local port is free, so the AWS sign-in cannot return here")
    try:
        registration = await asyncio.to_thread(
            lambda: client.register_client(
                clientName="amberowl",
                clientType="public",
                grantTypes=["authorization_code", "refresh_token"],
                # AWS ignores the port of a loopback address, as RFC 8252 asks.
                redirectUris=[f"http://127.0.0.1{_AWS_CALLBACK_PATH}"],
                issuerUrl=sso.start_url,
                scopes=sso.scopes,
            )
        )
        verifier, challenge = codex.generate_pkce()
        redirect = f"http://127.0.0.1:{server.port}{_AWS_CALLBACK_PATH}"
        query = urlencode(
            {
                "response_type": "code",
                "client_id": registration["clientId"],
                "redirect_uri": redirect,
                "state": state,
                "code_challenge_method": "S256",
                "code_challenge": challenge,
                "scopes": " ".join(sso.scopes),
            }
        )
        url = f"{client.meta.endpoint_url}/authorize?{query}"
        _require_https(url)
        show(url, "")
        open_in_browser(url)
        async with asyncio.timeout(_AWS_TIMEOUT):
            while (answer := server.wait(0)) is None:
                await asyncio.sleep(0.3)
    except TimeoutError:
        raise ValueError("The AWS sign-in was not finished in time") from None
    finally:
        await asyncio.to_thread(server.shutdown)
    code, _state, error = answer
    if error or not code:
        raise ValueError(f"AWS refused the sign-in: {error or 'no code was returned'}")
    granted = await asyncio.to_thread(
        lambda: client.create_token(
            clientId=registration["clientId"],
            clientSecret=registration["clientSecret"],
            grantType="authorization_code",
            code=code,
            codeVerifier=verifier,
            redirectUri=redirect,
        )
    )
    return _token(sso, registration, granted)


def _require_https(url: str) -> None:
    if urlsplit(url).scheme != "https":
        raise ValueError("AWS returned a sign-in address without https")


def _token(sso: SsoConfig, registration: dict[str, Any], granted: dict[str, Any]) -> dict[str, Any]:
    """The token as the AWS CLI stores it, so that botocore can use and renew it."""
    token = {
        "startUrl": sso.start_url,
        "region": sso.region,
        "accessToken": granted["accessToken"],
        "expiresAt": _timestamp(datetime.now(UTC) + timedelta(seconds=granted["expiresIn"])),
        "clientId": registration["clientId"],
        "clientSecret": registration["clientSecret"],
        "registrationExpiresAt": _timestamp(
            datetime.fromtimestamp(registration["clientSecretExpiresAt"], UTC)
        ),
    }
    if granted.get("refreshToken"):
        token["refreshToken"] = granted["refreshToken"]
    return token


async def _device_sign_in(
    client: Any, sso: SsoConfig, show: Callable[[str, str], None], *, opens: bool
) -> dict[str, Any]:
    request: dict[str, Any] = {"clientName": "amberowl", "clientType": "public"}
    if sso.session_name:
        request["scopes"] = sso.scopes
    registration = await asyncio.to_thread(lambda: client.register_client(**request))
    registered = {key: registration[key] for key in ("clientId", "clientSecret")}
    device = await asyncio.to_thread(
        lambda: client.start_device_authorization(**registered, startUrl=sso.start_url)
    )
    url: str = device.get("verificationUriComplete") or device["verificationUri"]
    _require_https(url)
    show(url, device["userCode"])
    if opens:
        open_in_browser(url)

    interval = device.get("interval") or 5
    deadline = asyncio.get_running_loop().time() + device["expiresIn"]
    while asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(interval)
        try:
            answer = await asyncio.to_thread(
                lambda: client.create_token(
                    **registered, grantType=_DEVICE_GRANT, deviceCode=device["deviceCode"]
                )
            )
        except client.exceptions.AuthorizationPendingException:
            continue
        except client.exceptions.SlowDownException:
            interval += 5
            continue
        except client.exceptions.ExpiredTokenException:
            break
        return _token(sso, registration, answer)
    raise ValueError("The AWS sign-in was not confirmed in time")


async def sign_in_to_chatgpt(show: Callable[[str, str], None], *, opens: bool) -> None:
    verifier, challenge = codex.generate_pkce()
    state = codex.create_state()
    url = codex.build_authorize_url(challenge, state)
    server = _try_start_callback_server()
    if server is None:
        raise ValueError(
            f"Port {codex.CALLBACK_PORT} is in use, so the sign-in cannot return here. "
            f"Run '{command()} auth login chatgpt --manual' in a terminal instead."
        )
    try:
        show(url, "")
        if opens:
            open_in_browser(url)
        async with asyncio.timeout(_CHATGPT_TIMEOUT):
            while (answer := server.wait(0)) is None:
                await asyncio.sleep(0.3)
    except TimeoutError:
        raise ValueError("The ChatGPT sign-in was not finished in time") from None
    finally:
        await asyncio.to_thread(server.shutdown)
    code, returned_state, error = answer
    # Any web page can call the address, so its text counts only with our state.
    if error and returned_state == state:
        raise ValueError(f"ChatGPT refused the sign-in: {error}")
    record = await asyncio.to_thread(
        lambda: _finish(code, returned_state, verifier, state, require_state=True)
    )
    codex.save_record(record)


async def sign_out_of_aws(profile: str) -> bool:
    """End the SSO session at AWS and remove its token. Returns whether there was one."""
    sso = sso_config(await asyncio.to_thread(read_aws_config, profile), profile)
    if sso is None:
        raise ValueError(f"The AWS profile '{profile}' has no SSO settings")
    return await asyncio.to_thread(_end_aws_session, profile, sso)


def _end_aws_session(profile: str, sso: SsoConfig) -> bool:
    cache = _token_cache()
    name = (sso.session_name or sso.start_url).encode()
    key = hashlib.sha1(name, usedforsecurity=False).hexdigest()  # the name AWS gives the file
    if key not in cache:
        return False
    try:
        token = cache[key].get("accessToken")
    except (KeyError, AttributeError):
        token = None  # An unreadable file is only removed.
    # Before asking AWS: without the file nothing here can use the session any more.
    with contextlib.suppress(KeyError):
        del cache[key]
    if not token:
        return True
    try:
        client = _sso_client(profile, sso.region)
        client.logout(accessToken=token)
    except (BotoCoreError, ClientError) as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code")
        if code != "UnauthorizedException":  # That one had already ended.
            raise ValueError(
                "The sign-in was removed from this computer, but AWS did not confirm its "
                f"end, so it may stay valid until it expires: {code or exc}"
            ) from None
    return True


async def sign_out_of_chatgpt() -> None:
    await asyncio.to_thread(codex.logout)
    if codex.read_record() is not None:
        raise ValueError(f"The sign-in could not be removed from {codex.AUTH_PATH}")
