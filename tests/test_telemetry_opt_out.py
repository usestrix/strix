"""An opt-out prevents analytics collection before the transport layer."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from unittest.mock import Mock

import pytest

from strix.report.state import ReportState
from strix.telemetry import _common, posthog, scarf


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize("telemetry", [posthog, scarf])
def test_opt_out_leaves_first_run_for_later_opt_in(
    telemetry: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setattr(_common, "_FIRST_RUN_CACHED", None)
    enabled = Mock(return_value=False)
    send = Mock(return_value=True)
    monkeypatch.setattr(telemetry, "_is_enabled", enabled)
    monkeypatch.setattr(telemetry, "_send", send)
    marker = tmp_path / ".strix" / ".seen"

    telemetry.start(None, None, is_whitebox=False, interactive=False, has_instructions=False)
    assert not marker.exists()
    assert _common._FIRST_RUN_CACHED is None
    send.assert_not_called()

    enabled.return_value = True
    telemetry.start(None, None, is_whitebox=False, interactive=False, has_instructions=False)
    assert marker.is_file()
    assert send.call_args.args[1]["first_run"] is True


@pytest.mark.parametrize("telemetry", [posthog, scarf])
def test_opt_out_keeps_local_exit_reason_without_collecting_usage(
    telemetry: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = ReportState()
    monkeypatch.setattr(telemetry, "_is_enabled", lambda: False)
    usage = Mock(return_value={})
    providers = Mock(return_value={})
    skills = Mock(return_value=[])
    send = Mock(return_value=False)
    monkeypatch.setattr(state, "get_process_llm_usage", usage)
    monkeypatch.setattr(state, "get_process_llm_providers", providers)
    monkeypatch.setattr(telemetry, "get_loaded_skill_names", skills)
    monkeypatch.setattr(telemetry, "_send", send)

    telemetry.end(state, exit_reason="user_exit")
    telemetry.end(state, exit_reason="completed")

    assert state.scan_ended_exit_reason == "user_exit"
    assert not state.posthog_scan_ended_sent
    assert not state.scarf_scan_ended_sent
    usage.assert_not_called()
    providers.assert_not_called()
    skills.assert_not_called()
    send.assert_not_called()
