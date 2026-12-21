"""Telegram Bot API notifier: one ``sendMessage`` per event, never raises."""

from __future__ import annotations

import asyncio
import html
import logging
from typing import TYPE_CHECKING, Any

import httpx

from strix.notify.base import meets_min_severity


if TYPE_CHECKING:
    from strix.notify.base import NotificationEvent


logger = logging.getLogger(__name__)

_API = "https://api.telegram.org/bot{token}/sendMessage"
_TIMEOUT_SECONDS = 5.0
_RETRY_DELAY_SECONDS = 0.5
_SNIPPET = 300

# Same colors the viewer uses for severity dots: red, orange, yellow, blue.
_SEVERITY_ICON = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🔵",
    "info": "⚪",
}


def severity_icon(severity: str | None) -> str:
    """Colored dot for a severity, matching the viewer's issue badge colors."""
    return _SEVERITY_ICON.get((severity or "").strip().lower(), "⚪")


class TelegramNotifier:
    """Posts each event to one chat. Failures are logged at WARNING and dropped."""

    def __init__(
        self,
        token: str,
        chat_id: str,
        min_severity: str = "low",
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self._token = token
        self._chat_id = chat_id
        self._min_severity = min_severity
        self._transport = transport

    def _redact(self, text: str) -> str:
        return text.replace(self._token, "[redacted]")

    def accepts(self, event: NotificationEvent) -> bool:
        if event.kind == "scan_finished" and event.severity is None:
            return True
        return meets_min_severity(event.severity or "info", self._min_severity)

    def render(self, event: NotificationEvent) -> str:
        def esc(value: str) -> str:
            return html.escape(value, quote=False)

        lines: list[str] = []
        if event.kind == "vulnerability_filed":
            icon = f"{severity_icon(event.severity)} "
            head = esc(event.severity.upper()) if event.severity else "FINDING"
            lines.append(f"{icon}<b>[{head}] {esc(event.title or 'Untitled finding')}</b>")
        else:
            lines.append(f"<b>{esc(event.title or 'Scan finished')}</b>")
        if event.cvss is not None:
            lines.append(f"CVSS {event.cvss:.1f}")
        for label, value in (
            ("Target", event.target),
            ("Run", event.run_name),
            ("Details", event.summary),
        ):
            if value:
                lines.append(f"{label} : {esc(value)}")
        if event.url:
            lines.append(esc(event.url))
        return "\n".join(lines)

    async def send(self, event: NotificationEvent) -> None:
        if not self.accepts(event):
            return
        payload: dict[str, Any] = {
            "chat_id": self._chat_id,
            "text": self.render(event),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        for attempt in (1, 2):
            if await self._post(payload):
                return
            if attempt == 1:
                await asyncio.sleep(_RETRY_DELAY_SECONDS)
        logger.warning("telegram notification dropped for %s", event.kind)

    async def _post(self, payload: dict[str, Any]) -> bool:
        url = _API.format(token=self._token)
        try:
            async with httpx.AsyncClient(
                timeout=_TIMEOUT_SECONDS, transport=self._transport
            ) as client:
                reply = await client.post(url, json=payload)
        except Exception as exc:  # noqa: BLE001 - a notification must never fail a scan
            logger.warning(
                "telegram notification failed (%s): %s",
                type(exc).__name__,
                self._redact(str(exc))[:_SNIPPET],
            )
            return False
        if reply.status_code < 400:
            return True
        logger.warning(
            "telegram notification rejected: HTTP %s %s",
            reply.status_code,
            self._redact(reply.text)[:_SNIPPET],
        )
        return False
