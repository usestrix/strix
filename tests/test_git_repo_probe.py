from __future__ import annotations

from typing import Any, Self

import pytest

from strix.interface import utils
from strix.interface.utils import infer_target_type


class _FakeResponse:
    def __init__(self, status_code: int, headers: dict[str, str]) -> None:
        self.status_code = status_code
        self.headers = headers

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        return None


def _answer(
    monkeypatch: pytest.MonkeyPatch, status_code: int, headers: dict[str, str]
) -> list[str]:
    requested: list[str] = []

    def fake_get(url: str, **_: Any) -> _FakeResponse:
        requested.append(url)
        return _FakeResponse(status_code, headers)

    monkeypatch.setattr(utils.requests, "get", fake_get)
    return requested


@pytest.mark.parametrize(
    "challenge",
    [
        'Basic realm="GitHub"',
        'basic realm="Gitea"',
        'Bearer, Basic realm="https://dev.azure.com/"',
    ],
)
def test_private_repo_with_basic_challenge_is_a_repository(
    monkeypatch: pytest.MonkeyPatch, challenge: str
) -> None:
    requested = _answer(monkeypatch, 401, {"WWW-Authenticate": challenge})

    target_type, details = infer_target_type("https://git.example.com/org/repo")

    assert target_type == "repository"
    assert details == {"target_repo": "https://git.example.com/org/repo"}
    assert requested == ["https://git.example.com/org/repo/info/refs?service=git-upload-pack"]


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"WWW-Authenticate": 'Bearer realm="api"'},
        {"WWW-Authenticate": 'Bearer error="invalid_token", error_description="basic"'},
        {
            "WWW-Authenticate": (
                'Bearer error="invalid_token", '
                'error_description="Token expired, basic authentication is disabled"'
            )
        },
        {"WWW-Authenticate": r'Bearer realm="a \"quoted\", basic"'},
    ],
)
def test_login_protected_api_is_a_web_application(
    monkeypatch: pytest.MonkeyPatch, headers: dict[str, str]
) -> None:
    _answer(monkeypatch, 401, headers)

    target_type, details = infer_target_type("https://app.example.com/api/v1/orgs")

    assert target_type == "web_application"
    assert details == {"target_url": "https://app.example.com/api/v1/orgs"}


def test_schemeless_api_path_with_401_is_a_web_application(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _answer(monkeypatch, 401, {"WWW-Authenticate": "Bearer"})

    target_type, details = infer_target_type("app.example.com/api/v1")

    assert target_type == "web_application"
    assert details == {"target_url": "https://app.example.com/api/v1"}


def test_other_client_errors_are_not_a_repository(monkeypatch: pytest.MonkeyPatch) -> None:
    _answer(monkeypatch, 403, {"WWW-Authenticate": 'Basic realm="x"'})

    assert infer_target_type("https://app.example.com/a/b")[0] == "web_application"


def test_smart_http_advertisement_is_a_repository(monkeypatch: pytest.MonkeyPatch) -> None:
    _answer(monkeypatch, 200, {"Content-Type": "application/x-git-upload-pack-advertisement"})

    assert infer_target_type("https://git.example.com/org/repo")[0] == "repository"
