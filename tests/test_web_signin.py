"""Signing in to AWS SSO and ChatGPT from the start page, without leaving the machine."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import socket
import sys
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from botocore.session import Session
from botocore.stub import ANY, Stubber
from botocore.tokens import SSOTokenProvider
from botocore.utils import JSONFileCache, SSOTokenLoader

from strix.config import codex
from strix.interface.web import setup as web_setup
from strix.interface.web import signin
from tests.test_web_gui import _command, _eventually
from tests.test_web_setup import _own_environment, models, page  # noqa: F401 - fixtures


if TYPE_CHECKING:
    from tests.test_web_setup import _Start

START_URL = "https://corp.awsapps.com/start"
AWS_CONFIG = f"""
[profile pentest]
sso_session = corp
region = eu-central-1
[sso-session corp]
sso_start_url = {START_URL}
sso_region = eu-west-1
[profile legacy]
sso_start_url = {START_URL}
sso_region = eu-west-1
[profile chained]
source_profile = pentest
role_arn = arn:aws:iam::123456789012:role/x
[profile loop]
source_profile = loop
[profile keys]
region = us-east-1
"""


@pytest.fixture(autouse=True)
def _aws(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config = tmp_path / "aws-config"
    config.write_text(AWS_CONFIG)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(signin.webbrowser, "open", lambda _url: pytest.fail("opened a browser"))


class _Aws:
    """The real client with canned answers, so requests are checked against the AWS model."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, **device: Any) -> None:
        self.shown: list[tuple[str, str]] = []
        client: Any = signin._oidc_client("pentest", "eu-west-1")
        self.stub = Stubber(client)
        self.stub.activate()
        monkeypatch.setattr(signin, "_oidc_client", lambda _profile, _region: client)
        expires = int((datetime.now(UTC) + timedelta(days=90)).timestamp())
        self.stub.add_response(
            "register_client",
            {"clientId": "id", "clientSecret": "cs", "clientSecretExpiresAt": expires},
        )
        self.stub.add_response(
            "start_device_authorization",
            {
                "deviceCode": "dc",
                "userCode": "ABCD-EFGH",
                "verificationUri": "https://device.sso.example/",
                "verificationUriComplete": "https://device.sso.example/?user_code=ABCD-EFGH",
                "expiresIn": 600,
                "interval": 1,
            }
            | device,
            {"clientId": "id", "clientSecret": "cs", "startUrl": START_URL},
        )

    def grant(self) -> None:
        self.stub.add_response(
            "create_token", {"accessToken": "at", "refreshToken": "rt", "expiresIn": 28800}
        )

    async def sign_in(self, profile: str) -> None:
        await signin.sign_in_to_aws(
            profile, lambda url, code: self.shown.append((url, code)), opens=False
        )


@pytest.mark.parametrize("profile", ["pentest", "chained"])
async def test_boto_can_use_the_saved_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, profile: str
) -> None:
    aws = _Aws(monkeypatch)
    aws.stub.add_client_error("create_token", "AuthorizationPendingException")
    aws.grant()
    await aws.sign_in(profile)
    aws.stub.assert_no_pending_responses()
    assert aws.shown == [("https://device.sso.example/?user_code=ABCD-EFGH", "ABCD-EFGH")]

    folder = tmp_path / ".aws" / "sso" / "cache"
    provider: Any = SSOTokenProvider(
        Session(profile="pentest"), cache=JSONFileCache(str(folder)), profile_name="pentest"
    )
    assert provider.load_token().get_frozen_token().token == "at"  # noqa: S105
    (saved,) = folder.iterdir()
    if sys.platform != "win32":
        assert saved.stat().st_mode & 0o077 == 0


class _Browser:
    """Stands in for the browser: it answers the redirect address of the opened page."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *answers: dict[str, str]) -> None:
        self.answers = answers
        self.query: dict[str, str] = {}
        self.address = ""
        self.statuses: list[int] = []
        self.opened = threading.Event()
        self.token_request: dict[str, Any] = {}
        client: Any = signin._oidc_client("pentest", "eu-west-1")
        client.meta.events.register(
            "before-parameter-build.sso-oidc.CreateToken",
            lambda params, **_kwargs: self.token_request.update(params),
        )
        self.stub = Stubber(client)
        self.stub.activate()
        expires = int((datetime.now(UTC) + timedelta(days=90)).timestamp())
        self.stub.add_response(
            "register_client",
            {"clientId": "id", "clientSecret": "cs", "clientSecretExpiresAt": expires},
            {
                "clientName": "amberowl",
                "clientType": "public",
                "grantTypes": ["authorization_code", "refresh_token"],
                "redirectUris": ["http://127.0.0.1/oauth/callback"],
                "issuerUrl": START_URL,
                "scopes": ["sso:account:access"],
            },
        )
        monkeypatch.setattr(signin, "_oidc_client", lambda _profile, _region: client)
        monkeypatch.setattr(signin.webbrowser, "open", self._open)

    def _open(self, url: str) -> None:
        self.address = url
        self.query = {key: value for key, (value,) in parse_qs(urlsplit(url).query).items()}
        for answer in self.answers:
            query = urlencode({"state": self.query["state"], **answer})
            try:
                with urllib.request.urlopen(f"{self.query['redirect_uri']}?{query}") as page:  # noqa: S310
                    self.statuses.append(page.status)
            except urllib.error.HTTPError as exc:
                self.statuses.append(exc.code)
        self.opened.set()

    def grant(self) -> None:
        self.stub.add_response(
            "create_token",
            {"accessToken": "at", "refreshToken": "rt", "expiresIn": 28800},
            {
                "clientId": "id",
                "clientSecret": "cs",
                "grantType": "authorization_code",
                "code": "own",
                "codeVerifier": ANY,
                "redirectUri": ANY,
            },
        )


async def test_a_browser_on_this_machine_signs_in_with_pkce(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Neither a foreign answer nor an empty one may end the wait.
    browser = _Browser(
        monkeypatch,
        {"code": "foreign", "state": "forged"},
        {"error": "call-this-number", "state": "forged"},
        {},
        {"code": "own"},
    )
    browser.grant()
    shown: list[tuple[str, str]] = []
    await signin.sign_in_to_aws("pentest", lambda *place: shown.append(place), opens=True)
    browser.stub.assert_no_pending_responses()
    assert await asyncio.to_thread(browser.opened.wait, 5)
    assert browser.statuses == [400, 400, 400, 200]
    assert shown == [(browser.address, "")]

    place = urlsplit(browser.address)
    assert (place.scheme, place.netloc) == ("https", "oidc.eu-west-1.amazonaws.com")
    assert place.path == "/authorize"
    assert browser.query["scopes"] == "sso:account:access"
    assert browser.query["code_challenge_method"] == "S256"
    verifier = browser.token_request["codeVerifier"]
    digest = hashlib.sha256(verifier.encode()).digest()
    assert browser.query["code_challenge"] == base64.urlsafe_b64encode(digest).decode().rstrip("=")
    assert verifier not in browser.address
    assert browser.token_request["redirectUri"] == browser.query["redirect_uri"]

    folder = tmp_path / ".aws" / "sso" / "cache"
    provider: Any = SSOTokenProvider(
        Session(profile="pentest"), cache=JSONFileCache(str(folder)), profile_name="pentest"
    )
    assert provider.load_token().get_frozen_token().token == "at"  # noqa: S105


async def test_a_refused_browser_sign_in_never_falls_back_to_a_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    browser = _Browser(monkeypatch, {"error": "access_denied", "error_description": "not allowed"})
    # A device code request would fail here: the stub has no answer for it.
    with pytest.raises(ValueError, match="refused the sign-in: not allowed"):
        await signin.sign_in_to_aws("pentest", lambda _url, _code: None, opens=True)
    browser.stub.assert_no_pending_responses()
    assert not (tmp_path / ".aws").exists()


@pytest.mark.parametrize("step", ["register_client", "create_token"])
async def test_aws_refusing_a_step_never_falls_back_to_a_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, step: str
) -> None:
    browser = _Browser(monkeypatch, {"code": "own"})
    if step == "register_client":
        browser.stub._queue.clear()  # type: ignore[attr-defined]
    browser.stub.add_client_error(step, "InvalidGrantException", "not here")
    with pytest.raises(ValueError, match="AWS refused the sign-in: not here"):
        await signin.sign_in_to_aws("pentest", lambda _url, _code: None, opens=True)
    browser.stub.assert_no_pending_responses()
    assert not (tmp_path / ".aws").exists()


async def test_ending_a_browser_sign_in_closes_its_port(monkeypatch: pytest.MonkeyPatch) -> None:
    browser = _Browser(monkeypatch)
    task = asyncio.create_task(
        signin.sign_in_to_aws("pentest", lambda _url, _code: None, opens=True)
    )
    assert await asyncio.to_thread(browser.opened.wait, 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    port = urlsplit(browser.query["redirect_uri"]).port
    with pytest.raises((ConnectionRefusedError, TimeoutError)):  # Windows tries for longer
        socket.create_connection(("127.0.0.1", port), 2)


async def test_an_unfinished_browser_sign_in_ends(monkeypatch: pytest.MonkeyPatch) -> None:
    _Browser(monkeypatch)
    monkeypatch.setattr(signin, "_AWS_TIMEOUT", 0.1)
    with pytest.raises(ValueError, match="not finished in time"):
        await signin.sign_in_to_aws("pentest", lambda _url, _code: None, opens=True)


@pytest.mark.parametrize(("profile", "device_code"), [("legacy", False), ("pentest", True)])
async def test_a_device_code_is_used_when_asked_for_or_without_a_session(
    monkeypatch: pytest.MonkeyPatch, profile: str, device_code: bool
) -> None:
    aws = _Aws(monkeypatch)
    aws.grant()
    monkeypatch.setattr(signin, "open_in_browser", lambda _url: None)
    shown: list[tuple[str, str]] = []
    await signin.sign_in_to_aws(
        profile, lambda *place: shown.append(place), opens=True, device_code=device_code
    )
    assert shown[0][1] == "ABCD-EFGH"


async def test_a_profile_without_a_session_is_saved_under_its_start_url(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    aws = _Aws(monkeypatch)
    aws.grant()
    await aws.sign_in("legacy")
    cache: Any = JSONFileCache(str(tmp_path / ".aws" / "sso" / "cache"))
    loader: Any = SSOTokenLoader(cache=cache)
    assert loader(START_URL)["accessToken"] == "at"


@pytest.mark.parametrize(
    ("code", "message"),
    [("AccessDeniedException", "refused"), ("ExpiredTokenException", "in time")],
)
async def test_a_refused_aws_sign_in_says_so_and_saves_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, code: str, message: str
) -> None:
    aws = _Aws(monkeypatch)
    aws.stub.add_client_error("create_token", code, "no")
    with pytest.raises(ValueError, match=message):
        await aws.sign_in("pentest")
    assert not (tmp_path / ".aws").exists()


async def test_only_a_https_address_is_shown(monkeypatch: pytest.MonkeyPatch) -> None:
    aws = _Aws(monkeypatch, verificationUriComplete="file:///etc/passwd")
    with pytest.raises(ValueError, match="https"):
        await aws.sign_in("pentest")
    assert aws.shown == []


@pytest.mark.parametrize("profile", ["keys", "loop", "missing"])
async def test_a_profile_without_sso_is_refused(profile: str) -> None:
    with pytest.raises(ValueError, match=r"SSO|could not be found"):
        await signin.sign_in_to_aws(profile, lambda _url, _code: None, opens=False)


def _free_port(monkeypatch: pytest.MonkeyPatch) -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])
    monkeypatch.setattr(codex, "CALLBACK_PORT", port)
    return port


@pytest.mark.parametrize("genuine", [True, False])
async def test_chatgpt_sign_in_only_takes_its_own_answer(
    monkeypatch: pytest.MonkeyPatch, genuine: bool
) -> None:
    port = _free_port(monkeypatch)
    saved: list[Any] = []
    monkeypatch.setattr(codex, "create_state", lambda: "own")
    monkeypatch.setattr(codex, "exchange_code", lambda code, _verifier: {"code": code})
    monkeypatch.setattr(codex, "save_record", saved.append)
    shown = asyncio.Event()
    task = asyncio.create_task(
        signin.sign_in_to_chatgpt(lambda _url, _code: shown.set(), opens=False)
    )
    await asyncio.wait_for(shown.wait(), 5)
    state = "own" if genuine else "forged"
    answer = f"http://127.0.0.1:{port}{codex.CALLBACK_PATH}?code=c&state={state}"
    await asyncio.to_thread(lambda: urllib.request.urlopen(answer).read())  # noqa: S310
    if genuine:
        await task
        assert saved == [{"code": "c"}]
    else:
        with pytest.raises(codex.CodexAuthError):
            await task
        assert saved == []


async def test_a_foreign_page_cannot_write_the_error(monkeypatch: pytest.MonkeyPatch) -> None:
    port = _free_port(monkeypatch)
    shown = asyncio.Event()
    task = asyncio.create_task(
        signin.sign_in_to_chatgpt(lambda _url, _code: shown.set(), opens=False)
    )
    await asyncio.wait_for(shown.wait(), 5)
    # A silent connection, as browsers open them ahead of time, must not block the answer.
    with socket.create_connection(("127.0.0.1", port)):
        answer = f"http://127.0.0.1:{port}{codex.CALLBACK_PATH}?error=call-this-number"
        await asyncio.to_thread(lambda: urllib.request.urlopen(answer).read())  # noqa: S310
        with pytest.raises(codex.CodexAuthError) as refused:
            await asyncio.wait_for(task, 5)
    assert "call-this-number" not in str(refused.value)


async def test_cancelling_the_chatgpt_sign_in_frees_the_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _free_port(monkeypatch)
    for _ in range(2):
        shown = asyncio.Event()
        task = asyncio.create_task(
            signin.sign_in_to_chatgpt(lambda _url, _code, shown=shown: shown.set(), opens=False)
        )
        await asyncio.wait_for(shown.wait(), 5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


async def test_the_page_shows_a_sign_in_and_can_cancel_it(
    page: _Start,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    release = asyncio.Event()

    async def fake(profile: str, show: Any, *, opens: bool, device_code: bool) -> None:
        assert (profile, opens, device_code) == ("pentest", False, True)
        show("https://device.sso.example/", "ABCD")
        await release.wait()

    monkeypatch.setattr(web_setup, "sign_in_to_aws", fake)
    tab = await page.tab()
    defaults = (await _command(tab, "setup.defaults", {}))["result"]
    known = {profile["name"]: profile["sso"] for profile in defaults["aws_profiles"]}
    assert (known["pentest"], known["legacy"], known["chained"]) == (True, True, True)
    assert (known["keys"], known["loop"]) == (False, False)

    assert not (await _command(tab, "setup.sign_in", {"service": "aws"}))["ok"]
    assert not (await _command(tab, "setup.sign_in", {"service": "other"}))["ok"]
    payload = {"service": "aws", "aws_profile": "pentest", "device_code": True}
    assert not (await _command(tab, "setup.sign_in", {**payload, "device_code": 1}))["ok"]
    assert (await _command(tab, "setup.sign_in", payload))["ok"]
    await _eventually(lambda: page.setup.snapshot()["sign_in"] is not None)
    assert page.setup.snapshot()["sign_in"]["code"] == "ABCD"
    await _command(tab, "setup.cancel", {})
    await _eventually(lambda: page.setup.phase == "idle")
    assert page.setup.snapshot()["sign_in"] is None
    assert page.setup.snapshot()["signed_in"] == ""

    release.set()
    await _command(tab, "setup.sign_in", payload)
    await _eventually(lambda: page.setup.phase == "idle")
    assert page.setup.snapshot()["signed_in"] == "aws"


# --- signing out ---------------------------------------------------------------


class _SignedIn:
    """A stored AWS token and the real client with canned answers."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, profile: str) -> None:
        sso = signin.sso_config(signin.read_aws_config(profile), profile)
        assert sso is not None
        loader: Any = signin.SSOTokenLoader(cache=signin._token_cache())
        loader.save_token(sso.start_url, {"accessToken": "at"}, sso.session_name)
        self.folder = tmp_path / ".aws" / "sso" / "cache"
        (self.folder / "other.json").write_text("{}")
        client: Any = signin._sso_client(profile, "eu-west-1")
        self.stub = Stubber(client)
        self.stub.activate()
        monkeypatch.setattr(signin, "_sso_client", lambda _profile, _region: client)

    def left(self) -> list[str]:
        return [path.name for path in self.folder.iterdir()]


@pytest.mark.parametrize("profile", ["pentest", "chained", "legacy"])
async def test_signing_out_of_aws_ends_the_session_there_and_here(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, profile: str
) -> None:
    aws = _SignedIn(monkeypatch, tmp_path, profile)
    aws.stub.add_response("logout", {}, {"accessToken": "at"})
    assert await signin.sign_out_of_aws(profile) is True
    aws.stub.assert_no_pending_responses()
    assert aws.left() == ["other.json"]
    assert await signin.sign_out_of_aws(profile) is False


async def test_a_session_that_had_ended_is_no_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    aws = _SignedIn(monkeypatch, tmp_path, "pentest")
    aws.stub.add_client_error("logout", "UnauthorizedException")
    assert await signin.sign_out_of_aws("pentest") is True
    assert aws.left() == ["other.json"]


async def test_a_sign_out_aws_did_not_confirm_is_reported(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    aws = _SignedIn(monkeypatch, tmp_path, "pentest")
    aws.stub.add_client_error("logout", "TooManyRequestsException")
    with pytest.raises(ValueError, match=r"AWS did not confirm.*TooManyRequests"):
        await signin.sign_out_of_aws("pentest")
    assert aws.left() == ["other.json"]


async def test_a_chatgpt_sign_in_that_stays_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(codex, "logout", lambda: None)
    monkeypatch.setattr(codex, "read_record", lambda: {"access": "a"})
    with pytest.raises(ValueError, match="could not be removed"):
        await signin.sign_out_of_chatgpt()
