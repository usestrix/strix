"""Tests for the auth-profile session check (helper, validation, task guidance)."""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404 - runs the generated helper under test
import sys
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING, ClassVar

import pytest

from strix.core.auth_profiles import (
    SESSION_CHECK_SANDBOX_PATH,
    AuthProfile,
    auth_profile_sandbox_files,
    load_auth_profiles,
    render_auth_profiles_section,
    session_check_helper_source,
    summarize_auth_profiles,
)


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


class _App(BaseHTTPRequestHandler):
    """Tiny target: /me needs cookie sid=good, /gone redirects to login."""

    seen_cookies: ClassVar[list[str]] = []

    def do_GET(self) -> None:
        cookie = self.headers.get("Cookie", "")
        _App.seen_cookies.append(cookie)
        if self.path == "/me":
            if "sid=good" in cookie:
                self._reply(200, b"<h1>Welcome back, qa.user</h1>")
            else:
                self._reply(200, b"<form id=login>Sign in</form>")
        elif self.path == "/gone":
            self.send_response(302)
            self.send_header("Location", "/login?next=/gone")
            self.end_headers()
        elif self.path == "/denied":
            self._reply(401, b"unauthorized")
        else:
            self._reply(404, b"nope")

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


@contextmanager
def _server() -> Iterator[str]:
    server = HTTPServer(("127.0.0.1", 0), _App)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def _helper(tmp_path: Path, profiles: list[dict[str, object]]) -> Path:
    profiles_path = tmp_path / "profiles.json"
    profiles_path.write_text(json.dumps({"profiles": profiles}), encoding="utf-8")
    helper = tmp_path / "check_session.py"
    helper.write_text(session_check_helper_source(profiles_path.as_posix()), encoding="utf-8")
    return helper


def _run(helper: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    return subprocess.run(  # noqa: S603  # nosec B603 - fixed interpreter + generated helper
        [sys.executable, str(helper), *args],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        check=False,
    )


def test_static_cookie_profile_is_authenticated(tmp_path: Path) -> None:
    with _server() as base:
        helper = _helper(
            tmp_path,
            [
                {
                    "name": "user",
                    "cookies": {"sid": "good"},
                    "session_check_url": f"{base}/me",
                    "session_check_contains": "Welcome back",
                }
            ],
        )
        result = _run(helper, "user", "--cookie", "sid=good")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("AUTHENTICATED: user")


def test_login_form_in_body_means_unauthenticated(tmp_path: Path) -> None:
    with _server() as base:
        helper = _helper(
            tmp_path,
            [
                {
                    "name": "user",
                    "cookies": {"sid": "expired"},
                    "session_check_url": f"{base}/me",
                    "session_check_absent": "Sign in",
                }
            ],
        )
        result = _run(helper, "user", "--cookie", "sid=expired")
    assert result.returncode == 1
    assert "UNAUTHENTICATED" in result.stdout
    assert "'Sign in'" in result.stdout


def test_cookie_override_checks_the_live_session(tmp_path: Path) -> None:
    _App.seen_cookies.clear()
    with _server() as base:
        helper = _helper(
            tmp_path,
            [
                {
                    "name": "user",
                    "cookies": {"sid": "stale"},
                    "session_check_url": f"{base}/me",
                    "session_check_contains": "Welcome back",
                }
            ],
        )
        result = _run(helper, "user", "--cookie", "sid=good; theme=dark")
    assert result.returncode == 0, result.stdout
    assert _App.seen_cookies == ["sid=good; theme=dark"]


@pytest.mark.parametrize(
    ("path", "reason"),
    [("/gone", "redirect 302 to /login?next=/gone (login page)"), ("/denied", "status 401")],
)
def test_redirect_and_401_mean_unauthenticated(tmp_path: Path, path: str, reason: str) -> None:
    with _server() as base:
        helper = _helper(
            tmp_path,
            [{"name": "user", "cookies": {"sid": "good"}, "session_check_url": f"{base}{path}"}],
        )
        result = _run(helper, "user", "--cookie", "sid=good")
    assert result.returncode == 1
    assert reason in result.stdout


def test_expected_status_is_enforced(tmp_path: Path) -> None:
    with _server() as base:
        helper = _helper(
            tmp_path,
            [
                {
                    "name": "user",
                    "cookies": {"sid": "good"},
                    "session_check_url": f"{base}/me",
                    "session_check_status": 204,
                }
            ],
        )
        result = _run(helper, "user", "--cookie", "sid=good")
    assert result.returncode == 1
    assert "status 200, expected 204" in result.stdout


def test_unknown_profile_and_missing_url_are_usage_errors(tmp_path: Path) -> None:
    helper = _helper(tmp_path, [{"name": "user", "cookies": {"sid": "good"}}])
    assert _run(helper, "nobody").returncode == 2
    no_url = _run(helper, "user")
    assert no_url.returncode == 2
    assert "no session_check_url" in no_url.stdout


def test_unreachable_target_is_an_error_not_a_verdict(tmp_path: Path) -> None:
    helper = _helper(
        tmp_path,
        [{"name": "user", "cookies": {"sid": "x"}, "session_check_url": "http://127.0.0.1:9/"}],
    )
    result = _run(helper, "user", "--cookie", "sid=x")
    assert result.returncode == 2
    assert result.stdout.startswith("ERROR:")


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ("session_check_status: 200", "need session_check_url"),
        ("session_check_url: ftp://app.example.test/me", "must start with http"),
        ('session_check_contains: "a\\nb"\n    session_check_url: https://x.test/', "control"),
        ("session_check_status: 42\n    session_check_url: https://x.test/", "greater than"),
    ],
)
def test_invalid_session_check_settings_are_rejected(
    tmp_path: Path, extra: str, message: str
) -> None:
    path = tmp_path / "p.yaml"
    path.write_text(f"- name: user\n    password: pw\n    {extra}\n".replace("\n    ", "\n  "))
    with pytest.raises(ValueError, match=message):
        load_auth_profiles([path])


def _profiles(tmp_path: Path, *, with_check: bool) -> list[AuthProfile]:
    path = tmp_path / "p.yaml"
    check = "\n  session_check_url: https://app.example.test/me" if with_check else ""
    path.write_text(f"- name: user\n  password: pw{check}\n", encoding="utf-8")
    return load_auth_profiles([path])


def test_helper_is_shipped_only_with_a_session_check(tmp_path: Path) -> None:
    with_check = auth_profile_sandbox_files(_profiles(tmp_path, with_check=True))
    without = auth_profile_sandbox_files(_profiles(tmp_path, with_check=False))
    assert SESSION_CHECK_SANDBOX_PATH in [entry["workspace_path"] for entry in with_check]
    assert SESSION_CHECK_SANDBOX_PATH not in [entry["workspace_path"] for entry in without]


def test_task_tells_agent_to_reauthenticate_and_how_to_check(tmp_path: Path) -> None:
    profiles = _profiles(tmp_path, with_check=True)
    summaries = summarize_auth_profiles(profiles)
    assert summaries[0]["session_check_url"] == "https://app.example.test/me"
    task = "\n".join(render_auth_profiles_section(summaries))
    assert f"python3 {SESSION_CHECK_SANDBOX_PATH} <profile-name>" in task
    assert "available for: user" in task
    assert "Re-authenticate and repeat the request" in task


def test_expiry_rule_is_given_even_without_a_check_url(tmp_path: Path) -> None:
    task = "\n".join(
        render_auth_profiles_section(summarize_auth_profiles(_profiles(tmp_path, with_check=False)))
    )
    assert "Re-authenticate and repeat the request" in task
    assert SESSION_CHECK_SANDBOX_PATH not in task
