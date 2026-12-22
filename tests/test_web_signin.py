"""Signing in to AWS SSO and ChatGPT from the start page, without leaving the machine."""

from __future__ import annotations

import asyncio
import socket
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from botocore.session import Session
from botocore.stub import Stubber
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
    assert saved.stat().st_mode & 0o077 == 0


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

    async def fake(profile: str, show: Any, *, opens: bool) -> None:
        assert (profile, opens) == ("pentest", False)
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
    payload = {"service": "aws", "aws_profile": "pentest"}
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
