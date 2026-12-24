# Part of amberowl, © 2026 Jakob Kretz.
# Contains code from Strix, © 2025 OmniSecure Inc. (Apache-2.0), modified.
"""A scan starts the fixed checks, hands over their results and ends them."""

from __future__ import annotations

import types
from typing import Any

import pytest
from agents import ModelSettings

import strix.tools.notes.tools as notes_tools
import strix.tools.todo.tools as todo_tools
from strix.config.settings import ActionApprovalSettings
from strix.core import runner
from strix.core.agents import AgentCoordinator
from strix.core.checks import current_checks
from strix.core.checks.fresh_rules import FreshRules
from strix.core.checks.levels import PRESETS
from strix.runtime import session_manager


@pytest.mark.parametrize("plan", ["new", "classic"])
async def test_a_scan_starts_and_ends_the_fixed_checks(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, plan: str
) -> None:
    monkeypatch.setattr(runner, "run_dir_for", lambda _scan_id: tmp_path)
    monkeypatch.setattr(runner, "runtime_state_dir", lambda _run_dir: tmp_path)
    monkeypatch.setattr(runner, "setup_scan_logging", lambda _run_dir: lambda: None)
    monkeypatch.setattr(runner, "set_scan_id", lambda _scan_id: None)

    settings = types.SimpleNamespace(
        action_approvals=ActionApprovalSettings(),
        llm=types.SimpleNamespace(
            model="openai/gpt-4o",
            api_base=None,
            effort_models=[],
            reasoning_effort="high",
            force_required_tool_choice=False,
            parallel_tool_calls=False,
            timeout=300,
            prompt_cache=True,
            extra_headers=None,
            extra_body=None,
        ),
        runtime=types.SimpleNamespace(max_context_images=3),
        telemetry=types.SimpleNamespace(run_record_timings=False),
    )
    monkeypatch.setattr(runner, "load_settings", lambda: settings)
    monkeypatch.setattr(runner, "configure_sdk_model_defaults", lambda _settings: None)
    monkeypatch.setattr(
        runner, "uses_chat_completions_tool_schema", lambda _model, _settings: False
    )

    monkeypatch.setattr(todo_tools, "hydrate_todos_from_disk", lambda _state_dir: None)
    monkeypatch.setattr(notes_tools, "hydrate_notes_from_disk", lambda _state_dir: None)

    uploaded: list[dict[str, Any]] = []
    fresh = FreshRules({}, {}, b"archive")

    async def _fetch() -> FreshRules:
        return fresh

    monkeypatch.setattr(runner, "fetch_fresh_rules", _fetch)

    async def _create_or_reuse(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        uploaded.extend(kwargs["extra_files"])
        return {"client": object(), "session": object(), "proxy": None}

    async def _cleanup(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(session_manager, "create_or_reuse", _create_or_reuse)
    monkeypatch.setattr(session_manager, "cleanup", _cleanup)

    monkeypatch.setattr(runner, "build_root_task", lambda _scan_config: "task")
    monkeypatch.setattr(runner, "build_scope_context", lambda _scan_config: {})
    monkeypatch.setattr(runner, "make_model_settings", lambda *_args, **_kwargs: ModelSettings())
    monkeypatch.setattr(runner, "build_strix_agent", lambda **_kwargs: object())
    monkeypatch.setattr(runner, "make_child_factory", lambda **_kwargs: lambda **_k: object())
    monkeypatch.setattr(runner, "open_agent_session", lambda _root_id, _db: object())

    seen: list[Any] = []

    async def _loop(**kwargs: Any) -> None:
        seen.append((kwargs["initial_input"], current_checks()))

    monkeypatch.setattr(runner, "run_agent_loop", _loop)
    events: list[str] = []

    class Checks:
        def __init__(self, *, urls: list[str], mode: str, **more: Any) -> None:
            assert more["fresh"] is fresh
            assert more["levels"] == {**PRESETS["quick"], "paths": "long", "ports": "all"}
            events.append(f"{mode} {urls}")

        def start(self) -> None:
            events.append("start")

        async def brief(self, _seconds: float) -> str:
            return "FIRST RESULTS"

        async def deliver_to(self, send: Any) -> None:
            await send("LATE RESULT")

        async def stop(self) -> None:
            events.append("stop")

    monkeypatch.setattr(runner, "FixedChecks", Checks)
    target = {"type": "web_application", "details": {"target_url": "https://a.example"}}
    await runner.run_strix_scan(
        scan_config={
            "targets": [target],
            "scan_mode": "quick",
            "check_plan": plan,
            "fresh_rules": True,
            "all_ports": True,
            "check_levels": {"paths": "long"},
        },
        scan_id="scan-test",
        image="img",
        coordinator=AgentCoordinator(),
    )
    [(task, during)] = seen
    assert (fresh.sandbox_files()[0] in uploaded) is (plan == "new")
    if plan == "new":
        assert events == ["quick ['https://a.example']", "start", "stop"]
        assert task == "task\n\nFIRST RESULTS"
        assert isinstance(during, Checks)
    else:
        assert (events, task, during) == ([], "task", None)
    assert current_checks() is None
