"""Notification channels. Inert unless Telegram is configured."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from strix.config.loader import active_config_path
from strix.notify.base import (
    NotificationEvent,
    Notifier,
    build_scan_finished_event,
    build_vulnerability_event,
)
from strix.notify.telegram import TelegramNotifier


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

__all__ = [
    "NotificationEvent",
    "Notifier",
    "build_scan_finished_event",
    "build_vulnerability_event",
    "load_notifiers",
    "notify_async",
    "send_event",
]


def _expand(value: object) -> str:
    """Resolve ``$VAR`` against the environment, as provider settings do."""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    return os.environ.get(text[1:], "").strip() if text.startswith("$") else text


def _setting(configured: object, env_name: str) -> str:
    return _expand(configured) or os.environ.get(env_name, "").strip()


def _read_config_file() -> Mapping[str, Any]:
    path: Path = active_config_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, Mapping) else {}


def load_notifiers(config: Mapping[str, Any] | None = None) -> list[Notifier]:
    """Enabled channels. ``[]`` when unconfigured, so the feature is inert."""
    data = config if config is not None else _read_config_file()
    section = data.get("notifications")
    telegram = section.get("telegram") if isinstance(section, Mapping) else None
    if telegram is not None and not isinstance(telegram, Mapping):
        return []
    settings: Mapping[str, Any] = telegram or {}
    if settings.get("enabled") is False:
        return []

    token = _setting(settings.get("bot_token"), "STRIX_TELEGRAM_BOT_TOKEN")
    chat_id = _setting(settings.get("chat_id"), "STRIX_TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        if settings:
            logger.warning(
                "telegram notifications disabled: bot_token and chat_id are both required",
            )
        return []
    min_severity = _expand(settings.get("min_severity")) or "low"
    return [TelegramNotifier(token, chat_id, min_severity)]


async def send_event(event: NotificationEvent) -> None:
    """Send to every enabled channel, in order. Never raises."""
    for notifier in load_notifiers():
        await notifier.send(event)


def notify_async(event: NotificationEvent) -> None:
    """Fire-and-forget send, so a caller's own latency does not change."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        logger.warning("notification skipped: no running event loop")
        return
    for notifier in load_notifiers():
        loop.create_task(notifier.send(event)).add_done_callback(_log_failure)


def _log_failure(task: asyncio.Task[None]) -> None:
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        logger.warning("notification task failed: %s", type(exc).__name__)
