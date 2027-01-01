"""Synthetic events must stay local even when contributors enable telemetry."""

from __future__ import annotations

from typing import TYPE_CHECKING
from unittest.mock import MagicMock

import requests

from strix.config import loader
from strix.telemetry import posthog, scarf


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def test_suite_keeps_synthetic_events_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(loader, "_override", tmp_path / "cli-config.json")
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.delenv("TELEMETRY", raising=False)
    monkeypatch.setenv("STRIX_TELEMETRY", "1")
    post = MagicMock()
    monkeypatch.setattr(requests, "post", post)

    assert loader.load_settings().telemetry.enabled is True
    posthog.finding("low")
    scarf.finding("low")
    assert post.call_count == 0
