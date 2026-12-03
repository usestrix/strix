from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from strix.config import loader
from strix.interface import cli


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from strix.core.agents import AgentCoordinator


@pytest.mark.asyncio
async def test_headless_panel_follows_activity_not_spawn_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def emit_events(
        *, coordinator: AgentCoordinator, event_sink: Callable[[str, object], None], **_: Any
    ) -> None:
        await coordinator.register("root", "Root", None)
        await coordinator.attach_runtime("root", model="provider/pro")
        await coordinator.register("a", "First child", "root")
        await coordinator.attach_runtime("a", model="provider/flash")
        await coordinator.register("b", "Second child", "root")
        await coordinator.attach_runtime("b", model="provider/pro")
        for agent_id in ("root", "a", "b", "a"):
            event_sink(agent_id, object())

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_LLM", "provider/pro")
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", tmp_path / "cli-config.json")
    monkeypatch.setattr(cli, "run_strix_scan", emit_events)
    monkeypatch.setattr(cli.atexit, "register", lambda *_: None)
    monkeypatch.setattr(cli.signal, "signal", lambda *_: None)
    monkeypatch.setattr(cli, "set_global_report_state", lambda _: None)
    await cli.run_cli(
        SimpleNamespace(
            run_name="model-display", targets_info=[], instruction="", non_interactive=True
        )
    )

    output = capsys.readouterr().out
    assert "Model provider/flash" in output
    assert "First child" not in output
