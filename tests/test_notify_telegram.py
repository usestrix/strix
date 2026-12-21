"""Telegram notifier: event shape, severity filter, send and failure paths."""

from __future__ import annotations

import logging
from typing import Any

import httpx
import pytest

from strix.notify import build_vulnerability_event, load_notifiers
from strix.notify.base import (
    NotificationEvent,
    build_scan_finished_event,
    meets_min_severity,
)
from strix.notify.telegram import TelegramNotifier, severity_icon


TOKEN = "123456:test-token-not-real"
CHAT_ID = "-1001234567890"
SEND_URL = f"https://api.telegram.org/bot{TOKEN}/sendMessage"

REPORT = {
    "id": "vuln-0001",
    "title": "Reflected XSS in /search",
    "severity": "high",
    "cvss": 7.4,
    "target": "https://example.com",
    "impact": "Script executes in the victim's browser.",
    "description": "Unencoded reflection.",
    "endpoint": "/search",
    "unknown_key": "ignored",
}


def ok(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"ok": True})


def _notifier(min_severity: str = "medium") -> TelegramNotifier:
    return TelegramNotifier(
        TOKEN,
        CHAT_ID,
        min_severity,
        transport=httpx.MockTransport(ok),
    )


def test_event_built_from_report() -> None:
    event = build_vulnerability_event(REPORT, run_name="nightly")

    assert event.kind == "vulnerability_filed"
    assert event.title == "Reflected XSS in /search"
    assert event.severity == "high"
    assert event.cvss == 7.4
    assert event.target == "https://example.com"
    assert event.summary == "Script executes in the victim's browser."
    assert event.run_name == "nightly"
    assert event.url is None

    fallback = build_vulnerability_event({"title": "x", "endpoint": "/api", "description": "d"})
    assert fallback.target == "/api"
    assert fallback.summary == "d"
    assert fallback.cvss is None


def test_severity_filter() -> None:
    assert meets_min_severity("high", "medium")
    assert meets_min_severity("medium", "medium")
    assert not meets_min_severity("low", "medium")
    assert not meets_min_severity("info", "medium")
    assert meets_min_severity("critical", "high")
    assert not meets_min_severity("medium", "high")

    event = build_vulnerability_event({**REPORT, "severity": "low"})
    assert not _notifier().accepts(event)


async def test_send_success_posts_expected_request() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    notifier = TelegramNotifier(TOKEN, CHAT_ID, transport=httpx.MockTransport(handler))
    await notifier.send(build_vulnerability_event(REPORT, run_name="nightly"))

    assert len(seen) == 1
    request = seen[0]
    assert str(request.url) == SEND_URL
    body = request.read().decode()
    assert f'"chat_id":"{CHAT_ID}"' in body
    assert '"parse_mode":"HTML"' in body
    assert '"disable_web_page_preview":true' in body
    assert "Reflected XSS in /search" in body
    assert "\U0001f7e0" in body


def test_severity_icon_matches_viewer_colors() -> None:
    assert severity_icon("critical") == "\U0001f534"
    assert severity_icon("high") == "\U0001f7e0"
    assert severity_icon("medium") == "\U0001f7e1"
    assert severity_icon("low") == "\U0001f535"
    assert severity_icon("info") == "\u26aa"
    assert severity_icon(None) == "\u26aa"
    assert severity_icon("HIGH") == "\U0001f7e0"

    notifier = _notifier("low")
    for severity, icon in (
        ("critical", "\U0001f534"),
        ("high", "\U0001f7e0"),
        ("medium", "\U0001f7e1"),
        ("low", "\U0001f535"),
    ):
        event = build_vulnerability_event({**REPORT, "severity": severity})
        text = notifier.render(event)
        assert text.startswith(f"{icon} <b>[{severity.upper()}] {event.title}</b>")
        assert text.count(icon) == 1


def test_render_layout() -> None:
    text = _notifier("low").render(build_vulnerability_event(REPORT, run_name="nightly"))
    assert text.splitlines() == [
        "\U0001f7e0 <b>[HIGH] Reflected XSS in /search</b>",
        "CVSS 7.4",
        "Target : https://example.com",
        "Run : nightly",
        "Details : Script executes in the victim's browser.",
    ]


def test_scan_finished_has_no_icon() -> None:
    notifier = _notifier("low")

    reported = notifier.render(
        build_scan_finished_event(run_name="nightly", counts={"critical": 1})
    )
    assert reported.startswith("<b>Scan finished</b>")
    for icon in ("\U0001f534", "\U0001f7e0", "\U0001f7e1", "\U0001f535", "\u26aa"):
        assert icon not in reported

    empty = notifier.render(build_scan_finished_event(run_name="nightly", counts={}))
    assert empty.startswith("<b>Scan finished</b>")


def test_default_min_severity_sends_low_and_above(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("STRIX_TELEGRAM_CHAT_ID", CHAT_ID)
    notifiers = load_notifiers({"notifications": {"telegram": {}}})
    assert len(notifiers) == 1

    notifier = notifiers[0]
    assert notifier.accepts(build_vulnerability_event({**REPORT, "severity": "low"}))
    assert notifier.accepts(build_vulnerability_event({**REPORT, "severity": "critical"}))
    assert not notifier.accepts(build_vulnerability_event({**REPORT, "severity": "info"}))


async def test_html_escaped_in_body() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    notifier = TelegramNotifier(TOKEN, CHAT_ID, transport=httpx.MockTransport(handler))
    await notifier.send(build_vulnerability_event({**REPORT, "title": "XSS in <b>&amp; search"}))

    assert "&lt;b&gt;&amp;amp; search" in seen[0].read().decode()


@pytest.mark.parametrize("status", [400, 500])
async def test_send_error_response_does_not_raise(status: int) -> None:
    calls: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(status, text=f"error for {TOKEN}")

    notifier = TelegramNotifier(TOKEN, CHAT_ID, transport=httpx.MockTransport(handler))
    await notifier.send(build_vulnerability_event(REPORT))
    assert len(calls) == 2


async def test_send_timeout_does_not_raise() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"timed out calling {SEND_URL}", request=request)

    notifier = TelegramNotifier(TOKEN, CHAT_ID, transport=httpx.MockTransport(handler))
    await notifier.send(build_vulnerability_event(REPORT))


async def test_retry_after_transient_failure() -> None:
    replies = [httpx.Response(503), httpx.Response(200, json={"ok": True})]

    def handler(_request: httpx.Request) -> httpx.Response:
        return replies.pop(0)

    notifier = TelegramNotifier(TOKEN, CHAT_ID, transport=httpx.MockTransport(handler))
    await notifier.send(build_vulnerability_event(REPORT))
    assert replies == []


async def test_token_redacted_in_logs(caplog: pytest.LogCaptureFixture) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot connect to {SEND_URL}", request=request)

    caplog.set_level(logging.DEBUG)
    notifier = TelegramNotifier(TOKEN, CHAT_ID, transport=httpx.MockTransport(handler))
    await notifier.send(build_vulnerability_event(REPORT))

    assert TOKEN not in caplog.text
    assert "[redacted]" in caplog.text


async def test_token_absent_from_logs_on_http_error(caplog: pytest.LogCaptureFixture) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text=f"Unauthorized for bot {TOKEN}")

    caplog.set_level(logging.DEBUG)
    notifier = TelegramNotifier(TOKEN, CHAT_ID, transport=httpx.MockTransport(handler))
    await notifier.send(build_vulnerability_event(REPORT))

    assert TOKEN not in caplog.text


def test_disabled_when_unconfigured(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.delenv("STRIX_TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("STRIX_TELEGRAM_CHAT_ID", raising=False)

    def no_network(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("no network call expected")

    monkeypatch.setattr(httpx.AsyncClient, "post", no_network)
    empty: tuple[dict[str, Any], ...] = (
        {},
        {"notifications": {}},
        {"notifications": {"telegram": None}},
    )
    for config in empty:
        assert load_notifiers(config) == []
    assert caplog.text == ""

    monkeypatch.setenv("STRIX_TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("STRIX_TELEGRAM_CHAT_ID", CHAT_ID)
    assert load_notifiers({"notifications": {"telegram": {"enabled": False}}}) == []


def test_env_expansion_and_missing_channel_warns(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("STRIX_TELEGRAM_CHAT_ID", CHAT_ID)
    monkeypatch.delenv("STRIX_TELEGRAM_BOT_TOKEN", raising=False)
    config = {
        "notifications": {
            "telegram": {
                "bot_token": "$STRIX_UNSET_TELEGRAM_TOKEN",
                "chat_id": "$STRIX_TELEGRAM_CHAT_ID",
                "min_severity": "critical",
            },
        },
    }
    caplog.set_level(logging.WARNING)
    assert load_notifiers(config) == []
    assert "both required" in caplog.text

    monkeypatch.setenv("STRIX_UNSET_TELEGRAM_TOKEN", TOKEN)
    notifiers = load_notifiers(config)
    assert len(notifiers) == 1
    assert not notifiers[0].accepts(build_vulnerability_event(REPORT))


def test_scan_finished_summary() -> None:
    event = build_scan_finished_event(run_name="nightly", counts={})
    assert event.kind == "scan_finished"
    assert event.severity is None
    assert event.summary == "0 finding(s)"
    assert _notifier().accepts(event)

    counted = build_scan_finished_event(run_name="nightly", counts={"high": 1, "low": 2})
    assert counted.severity == "high"
    assert counted.summary == "3 finding(s): 1 high, 2 low"


def test_scan_finished_respects_min_severity() -> None:
    event = build_scan_finished_event(run_name="nightly", counts={"low": 1})
    assert not _notifier().accepts(event)


def test_event_defaults() -> None:
    event = NotificationEvent(kind="scan_finished")
    assert event.created_at.tzinfo is not None
    assert not _notifier().accepts(NotificationEvent(kind="vulnerability_filed", severity="info"))
