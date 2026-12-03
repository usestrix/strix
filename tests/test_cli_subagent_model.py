import argparse
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from agents import RunConfig
from agents.models.openai_chatcompletions import OpenAIChatCompletionsModel
from agents.models.openai_responses import OpenAIResponsesModel

from strix.agents.factory import make_child_factory
from strix.config import load_settings
from strix.config.models import StrixProvider, resolve_api_type
from strix.core.execution import spawn_child_agent
from strix.core.inputs import build_root_task
from strix.core.runner import run_strix_scan
from strix.interface.cli import run_cli
from strix.interface.cli_args import load_resume_state, parse_arguments
from strix.interface.scan_setup import _persist_run_record
from strix.interface.tui.runtime import GoTuiRuntime
from strix.report.state import ReportState
from strix.report.writer import read_run_record


def _unwrap_sdk_model(model: object) -> object:
    current = model
    for _ in range(4):
        inner = getattr(current, "_inner", None) or getattr(current, "inner", None)
        if inner is None:
            break
        current = inner
    return current


def test_subagent_model_default_none(monkeypatch):
    """Verify --subagent-model defaults to None when omitted."""
    monkeypatch.setattr("sys.argv", ["strix", "--target", "https://example.com"])
    args = parse_arguments()
    assert args.subagent_model is None


def test_subagent_model_flag_parsed(monkeypatch):
    """Verify --subagent-model accepts a model name."""
    monkeypatch.setattr(
        "sys.argv",
        ["strix", "--target", "https://example.com", "--subagent-model", "claude-3-5-haiku"],
    )
    args = parse_arguments()
    assert args.subagent_model == "claude-3-5-haiku"


def test_real_save_and_resume_round_trip(monkeypatch, tmp_path):
    """Verify _persist_run_record and ReportState persist subagent_model for load_resume_state."""
    monkeypatch.setattr("strix.interface.scan_setup.run_dir_for", lambda _r: tmp_path)
    monkeypatch.setattr("strix.interface.cli_args.run_dir_for", lambda _r: tmp_path)
    monkeypatch.setattr("strix.report.state.run_dir_for", lambda _r: tmp_path)

    args = argparse.Namespace(
        run_name="test-run",
        targets_info=[{"type": "domain", "original": "example.com", "details": {}}],
        scan_mode="deep",
        instruction="Focus on auth",
        user_instruction="Focus on auth",
        non_interactive=True,
        local_sources=[],
        workspace_files=[],
        workspace_mount=None,
        diff_scope={"active": False},
        scope_mode="auto",
        diff_base=None,
        subagent_model="gpt-4o-mini",
    )
    _persist_run_record(args)

    state = ReportState("test-run")
    state.hydrate_from_run_dir()
    state.set_scan_config(
        {
            "targets": args.targets_info,
            "user_instructions": "Focus on auth",
            "scan_mode": "deep",
            "subagent_model": "gpt-4o-mini",
        }
    )
    state.save_run_data()

    persisted = read_run_record(tmp_path)
    assert persisted is not None
    assert persisted["subagent_model"] == "gpt-4o-mini"

    state_dir = tmp_path / ".state"
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "agents.json").write_text("{}", encoding="utf-8")

    resumed_args = argparse.Namespace(
        resume="test-run",
        subagent_model=None,
        scan_mode="deep",
        diff_scope="auto",
        targets_info=[],
        workspace_mount=None,
        instruction=None,
        local_sources=[],
        skills=[],
    )
    load_resume_state(resumed_args)
    assert resumed_args.subagent_model == "gpt-4o-mini"


async def test_run_cli_preserves_user_instructions_and_subagent_model(monkeypatch, tmp_path):
    """Verify run_cli passes user_instructions and subagent_model into scan_config."""
    captured: dict[str, object] = {}

    async def fake_run_strix_scan(**kwargs):
        captured.update(kwargs)

    monkeypatch.setattr("strix.interface.cli.run_strix_scan", fake_run_strix_scan)
    monkeypatch.setattr("strix.report.state.run_dir_for", lambda _r: tmp_path)

    args = argparse.Namespace(
        run_name="headless-run",
        targets_info=[{"type": "domain", "original": "example.com", "details": {}}],
        instruction="Check IDOR on /api/users",
        subagent_model="anthropic/claude-sonnet-4-5",
        diff_scope={"active": False},
        scan_mode="deep",
        non_interactive=True,
        local_sources=[],
        workspace_files=[],
        scope_mode="auto",
        skills=[],
        diff_base=None,
        user_explicit_instruction="",
        max_turns=10,
        max_budget_usd=None,
        budget_policy="stop",
        proxy_upstream=None,
        resume=None,
        output_dir=None,
    )

    await run_cli(args)

    scan_config = captured["scan_config"]
    assert isinstance(scan_config, dict)
    assert scan_config["user_instructions"] == "Check IDOR on /api/users"
    assert scan_config["subagent_model"] == "anthropic/claude-sonnet-4-5"
    assert "Check IDOR on /api/users" in build_root_task(scan_config)


def test_openai_root_with_anthropic_child_tool_conversion():
    """Verify child factory builds Anthropic child tools without OpenAI strict/hosted conflicts."""
    child_factory = make_child_factory(
        scan_mode="deep",
        is_whitebox=False,
        chat_completions_tools=True,
        strict_tool_schemas=False,
        subagent_model="anthropic/claude-sonnet-4-5",
        supports_images=True,
    )
    child = child_factory(name="Subagent", skills=[])
    assert child.model == "anthropic/claude-sonnet-4-5"
    assert len(child.tools) > 0


async def test_spawn_child_agent_uses_child_run_config_model(monkeypatch, tmp_path):
    """Verify spawned child receives child RunConfig model rather than root model."""
    observed_models: list[object] = []

    async def fake_run_agent_loop(*, agent, run_config, **_kwargs):
        observed_models.append((agent.model, run_config.model))

    monkeypatch.setattr("strix.core.execution.run_agent_loop", fake_run_agent_loop)
    monkeypatch.setattr("strix.core.execution.open_agent_session", lambda *_a, **_kw: MagicMock())

    attached_tasks = []

    async def fake_attach_runtime(_agent_id, **kwargs):
        if "task" in kwargs and kwargs["task"] is not None:
            attached_tasks.append(kwargs["task"])

    coordinator = MagicMock()
    coordinator.register = AsyncMock()
    coordinator.attach_runtime = AsyncMock(side_effect=fake_attach_runtime)
    coordinator.is_shutting_down = True

    factory = make_child_factory(subagent_model="claude-3-5-haiku")
    child_run_config = RunConfig(model="claude-3-5-haiku")

    await spawn_child_agent(
        coordinator=coordinator,
        factory=factory,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=child_run_config,
        max_turns=5,
        interactive=False,
        parent_ctx={"agent_id": "root", "parent_id": None},
        parent_history=[],
        name="Child",
        task="Inspect endpoint",
        skills=[],
    )

    for task in attached_tasks:
        await task

    assert observed_models == [("claude-3-5-haiku", "claude-3-5-haiku")]


async def test_tui_init_run_state_propagates_subagent_model(monkeypatch, tmp_path):
    """Verify GoTuiRuntime.init_run_state copies subagent_model into scan_config."""
    monkeypatch.setattr("strix.report.state.run_dir_for", lambda _r: tmp_path)

    args = SimpleNamespace(
        run_name="tui-run",
        targets_info=[{"type": "domain", "original": "example.com", "details": {}}],
        instruction="Audit auth",
        subagent_model="gpt-4o-mini",
        diff_scope={"active": False},
        scan_mode="deep",
        local_sources=[],
        workspace_files=[],
        scope_mode="auto",
        skills=[],
        diff_base=None,
        user_explicit_instruction="",
        workspace_mount=None,
        workspace_subdir=None,
    )

    runtime = object.__new__(GoTuiRuntime)
    runtime.args = args
    runtime.live_view = MagicMock()
    runtime.controller = MagicMock()

    runtime.init_run_state()
    assert runtime.scan_config["subagent_model"] == "gpt-4o-mini"


def test_strix_provider_pins_api_route_per_provider_instance(monkeypatch):
    """Verify separate StrixProvider instances isolate Responses vs chat-completions routes."""
    monkeypatch.setenv("STRIX_LLM", "gpt-4o-mini")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-route")
    monkeypatch.delenv("STRIX_API_TYPE", raising=False)
    settings = load_settings(reload=True)

    responses_provider = StrixProvider(
        openai_use_responses=(resolve_api_type("gpt-5", settings) == "responses")
    )
    chat_provider = StrixProvider(
        openai_use_responses=(resolve_api_type("gpt-4o-mini", settings) == "responses")
    )

    root_sdk_model = _unwrap_sdk_model(responses_provider.get_model("gpt-5"))
    child_sdk_model = _unwrap_sdk_model(chat_provider.get_model("gpt-4o-mini"))
    assert isinstance(root_sdk_model, OpenAIResponsesModel)
    assert isinstance(child_sdk_model, OpenAIChatCompletionsModel)

    chat_root = _unwrap_sdk_model(chat_provider.get_model("gpt-4o-mini"))
    responses_child = _unwrap_sdk_model(responses_provider.get_model("gpt-5"))
    assert isinstance(chat_root, OpenAIChatCompletionsModel)
    assert isinstance(responses_child, OpenAIResponsesModel)


async def test_runner_route_isolation_and_subscription_root_with_api_key_child(
    monkeypatch, tmp_path
):
    """Verify run_strix_scan isolates routes and binds LLM_API_KEY under a chatgpt/ root."""
    monkeypatch.setenv("STRIX_LLM", "chatgpt/gpt-5.4")
    monkeypatch.setenv("LLM_API_KEY", "sk-child-only-key")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("STRIX_API_TYPE", raising=False)
    fresh_settings = load_settings(reload=True)

    monkeypatch.setattr("strix.core.runner.load_settings", lambda: fresh_settings)
    monkeypatch.setattr("strix.config.models.load_settings", lambda: fresh_settings)
    monkeypatch.setattr("strix.core.runner.run_dir_for", lambda _s: tmp_path)
    monkeypatch.setattr("strix.core.runner.setup_scan_logging", lambda _d: lambda: None)
    monkeypatch.setattr("strix.config.codex.get_subscription_client", MagicMock())

    fake_session = MagicMock()
    fake_session.write = AsyncMock()
    monkeypatch.setattr(
        "strix.core.runner.session_manager.create_or_reuse",
        AsyncMock(
            return_value={
                "client": MagicMock(),
                "session": fake_session,
                "caido_client": None,
            }
        ),
    )

    captured_child_configs: list[RunConfig] = []

    async def fake_run_agent_loop(*, context, **_kwargs):
        await context["spawn_child_agent"](name="Child", task="Check endpoint", skills=[])

    async def fake_start_child_agent(*, factory, run_config, **_kwargs):
        captured_child_configs.append(run_config)
        child = factory(name="Child", skills=[])
        sdk_model = _unwrap_sdk_model(run_config.model_provider.get_model(child.model))
        assert isinstance(sdk_model, OpenAIChatCompletionsModel)
        return {"agent_id": "child-1"}

    monkeypatch.setattr("strix.core.runner.run_agent_loop", fake_run_agent_loop)
    monkeypatch.setattr("strix.core.runner.start_child_agent", fake_start_child_agent)

    await run_strix_scan(
        scan_config={
            "targets": [{"type": "domain", "original": "example.com", "details": {}}],
            "subagent_model": "gpt-4o-mini",
        },
        scan_id="sub-root-test",
        image="strix-sandbox:latest",
        cleanup_on_exit=False,
    )

    assert len(captured_child_configs) == 1
    assert captured_child_configs[0].model == "gpt-4o-mini"
