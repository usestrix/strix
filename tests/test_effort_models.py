"""Tests for picking each sub-agent's model by effort (``STRIX_EFFORT_LLMS``)."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any, cast
from unittest.mock import MagicMock, patch

import pytest
from agents import (
    OpenAIChatCompletionsModel,
    OpenAIResponsesModel,
    RunConfig,
    set_default_openai_client,
)
from agents.tool_context import ToolContext
from agents.usage import Usage
from openai import AsyncOpenAI

from strix.agents import factory
from strix.config import loader
from strix.config.models import (
    provider_for_model,
    resolve_api_type,
    resolve_effort_models,
    uses_chat_completions_tool_schema,
)
from strix.config.settings import LlmSettings, Settings
from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.core.execution import respawn_subagents, spawn_child_agent
from strix.core.hooks import LLM_MODEL_KEY, ReportUsageHooks
from strix.interface import scan_setup
from strix.report import usage as usage_module
from strix.report.usage import LLMUsageLedger
from strix.tools.agents_graph.tools import create_agent


if TYPE_CHECKING:
    from pathlib import Path


MAIN = "openai/gpt-5-mini"
LOW = "openai/gpt-5-nano"
HIGH = "openai/gpt-5"


def _settings(effort_models: Any, main: str = MAIN, api_base: str | None = None) -> Settings:
    return Settings(
        llm=LlmSettings(STRIX_LLM=main, STRIX_EFFORT_LLMS=effort_models, LLM_API_BASE=api_base)
    )


@pytest.mark.parametrize(
    ("configured", "expected"),
    [
        (None, []),
        ("", []),
        (f"{LOW},{HIGH}", [LOW, HIGH]),
        (f" {LOW} , ,{HIGH}, ", [LOW, HIGH]),
        (json.dumps([LOW, HIGH]), [LOW, HIGH]),
        ([LOW, f" {HIGH} "], [LOW, HIGH]),
        (LOW, [LOW]),
    ],
)
def test_effort_models_are_a_comma_separated_list_or_a_json_array(
    configured: Any, expected: list[str]
) -> None:
    assert _settings(configured).llm.effort_models == expected


def test_effort_models_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_EFFORT_LLMS", f"{LOW},{HIGH}")

    assert LlmSettings().effort_models == [LOW, HIGH]


def test_effort_models_keep_their_order_repeats_and_the_main_model() -> None:
    names = [LOW, MAIN, MAIN, HIGH]

    assert resolve_effort_models(MAIN, _settings(names)) == names


def test_an_effort_model_on_another_provider_is_refused() -> None:
    names = [LOW, "anthropic/claude-sonnet-4-5"]

    with pytest.raises(ValueError, match=r"STRIX_EFFORT_LLMS=anthropic/.* different provider"):
        resolve_effort_models(MAIN, _settings(names))
    # One LLM_API_BASE serves every model.
    assert resolve_effort_models(MAIN, _settings(names, api_base="https://gw.example/v1")) == names


def test_explicit_connections_do_not_inherit_main_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    other = "anthropic/claude-sonnet-4-5"
    connections = {
        LOW: {"api_key": "child-key", "api_base": "https://child.example/v1"},
        other: {"api_key": "anthropic-key", "api_base": "https://api.anthropic.com"},
    }
    monkeypatch.setenv("STRIX_MODEL_CONNECTIONS", json.dumps(connections))
    settings = _settings([LOW, other])
    assert resolve_effort_models(MAIN, settings) == [LOW, other]
    client = AsyncOpenAI(api_key="main-key", base_url="https://main.example/v1")
    set_default_openai_client(client, use_for_tracing=False)
    try:
        for name, connection in connections.items():
            model: Any = provider_for_model(name, settings).get_model(name)
            while hasattr(model, "_inner"):
                model = model._inner
            if name == LOW:
                assert model._client.api_key == connection["api_key"]
                assert str(model._client.base_url) == connection["api_base"] + "/"
            else:
                assert model.api_key == connection["api_key"]
                assert model.base_url == connection["api_base"]
    finally:
        set_default_openai_client(None, use_for_tracing=False)  # type: ignore[arg-type]


def test_invalid_connection_does_not_expose_secrets() -> None:
    with pytest.raises(ValueError) as error:
        LlmSettings(STRIX_MODEL_CONNECTIONS={LOW: {"api_key": "secret-child-key"}})
    assert "secret-child-key" not in str(error.value)
    llm = LlmSettings(
        STRIX_MODEL_CONNECTIONS={
            LOW: {
                "api_key": "secret-child-key",
                "api_base": "https://child.example/v1",
            }
        }
    )
    assert "secret-child-key" not in repr(llm)


def test_main_model_connection_is_not_ambiguous() -> None:
    settings = Settings(
        llm=LlmSettings(
            STRIX_LLM=MAIN,
            STRIX_MODEL_CONNECTIONS={
                MAIN: {
                    "api_key": "other-key",
                    "api_base": "https://other.example/v1",
                }
            },
        )
    )
    with pytest.raises(ValueError, match="Configure the main model"):
        resolve_effort_models(MAIN, settings)


@pytest.mark.asyncio
async def test_preflight_uses_each_connections_request_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        llm=LlmSettings(
            STRIX_LLM=MAIN,
            LLM_API_KEY="main-key",
            LLM_EXTRA_HEADERS={"X-Tenant": "main-secret"},
            LLM_EXTRA_BODY={"main_only": True},
            STRIX_API_TYPE="responses",
            STRIX_EFFORT_LLMS=[LOW],
            STRIX_MODEL_CONNECTIONS={
                LOW: {
                    "api_key": "child-key",
                    "api_base": "https://child.example/v1",
                    "api_type": "chat_completions",
                    "extra_headers": {"X-Tenant": "child-secret"},
                    "extra_body": {"child_only": True},
                }
            },
        )
    )
    seen: dict[str, Any] = {}

    async def request(_model: Any, **kwargs: Any) -> None:
        seen[kwargs["model_name"]] = kwargs

    monkeypatch.setattr(scan_setup, "preflight_request", request)
    with patch("strix.config.models.configure_sdk_model_defaults"):
        monkeypatch.setenv("OPENAI_API_KEY", "main-key")
        await scan_setup.preflight_model_connection(MAIN, settings=settings)
    assert seen[LOW]["extra_headers"] == {"X-Tenant": "child-secret"}
    assert seen[LOW]["extra_body"] == {"child_only": True}
    assert seen[MAIN]["extra_headers"] == {"X-Tenant": "main-secret"}
    assert resolve_api_type(LOW, settings) == "chat_completions"
    assert resolve_api_type(MAIN, settings) == "responses"


@pytest.mark.parametrize(
    ("main", "other"),
    [
        (MAIN, "chatgpt/gpt-5"),
        ("chatgpt/gpt-5", HIGH),
        ("chatgpt/gpt-5", "any-llm/chatgpt/gpt-5"),
        ("chatgpt/gpt-5", "litellm/chatgpt/gpt-5"),
        ("openrouter/openai/gpt-5", HIGH),
    ],
)
def test_the_main_models_key_never_goes_to_another_provider(main: str, other: str) -> None:
    with pytest.raises(ValueError, match="different provider"):
        resolve_effort_models(main, _settings([other], main=main))
    # One LLM_API_BASE serves every model, but never a subscription model.
    shared_base = _settings([other], main=main, api_base="https://gw.example/v1")
    if "chatgpt/" in main + other:
        with pytest.raises(ValueError, match="different provider"):
            resolve_effort_models(main, shared_base)
    else:
        assert resolve_effort_models(main, shared_base) == [other]


@pytest.mark.parametrize(
    ("main", "other"),
    [(MAIN, "gpt-5"), ("openrouter/a/b", "litellm/openrouter/c/d"), ("chatgpt/gpt-5", "chatgpt/x")],
)
def test_an_effort_model_on_the_same_provider_is_accepted(main: str, other: str) -> None:
    assert resolve_effort_models(main, _settings([other], main=main)) == [other]


@pytest.mark.parametrize(
    ("name", "api_type", "expected"),
    [
        (HIGH, None, OpenAIResponsesModel),
        (HIGH, "chat_completions", OpenAIChatCompletionsModel),
        ("openai/my-private-model", None, OpenAIChatCompletionsModel),
    ],
)
def test_an_effort_models_client_and_tools_use_its_own_api_route(
    monkeypatch: pytest.MonkeyPatch, name: str, api_type: Any, expected: type
) -> None:
    """The process-wide route is the main model's; an effort model's is worked out for it."""
    monkeypatch.setenv("OPENAI_API_KEY", "main-key")
    settings = Settings(llm=LlmSettings(STRIX_LLM=MAIN, STRIX_API_TYPE=api_type))

    model: Any = provider_for_model(name, settings).get_model(name)
    while hasattr(model, "_inner"):
        model = model._inner

    assert isinstance(model, expected)
    assert uses_chat_completions_tool_schema(name, settings) is (
        expected is OpenAIChatCompletionsModel
    )
    assert resolve_api_type(MAIN, settings) == (api_type or "responses")


def test_openrouter_effort_model_can_use_any_llm(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    main = "openrouter/openai/gpt-5"
    names = ["any-llm/openrouter/openai/gpt-5-nano"]

    assert resolve_effort_models(main, _settings(names, main=main)) == names


def test_any_llm_adapter_does_not_make_different_providers_equivalent() -> None:
    main = "any-llm/openrouter/openai/gpt-5"
    names = ["any-llm/anthropic/claude-sonnet-4-5"]

    with pytest.raises(ValueError, match="different provider"):
        resolve_effort_models(main, _settings(names, main=main))


def test_a_changed_connection_drops_the_stored_effort_models(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"STRIX_LLM": "file-model", "STRIX_EFFORT_LLMS": f"{LOW},{HIGH}"}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", target)

    assert loader.load_settings().llm.effort_models == [LOW, HIGH]

    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setenv("STRIX_LLM", "env-model")

    assert loader.load_settings().llm.effort_models == []


# --- the tool every agent sees ------------------------------------------------------


async def _call(tool: Any, spawner: Any, **args: Any) -> dict[str, Any]:
    context = {"coordinator": AgentCoordinator(), "agent_id": "root", "spawn_child_agent": spawner}
    args = {"name": "Recon", "task": "map it", "inherit_context": False, "skills": None, **args}
    ctx = ToolContext(
        context=context, tool_name=tool.name, tool_call_id="call-1", tool_arguments="{}"
    )
    return cast("dict[str, Any]", json.loads(await tool.on_invoke_tool(ctx, json.dumps(args))))


def _spawn_tool(agent: Any) -> Any:
    return next(tool for tool in agent.tools if tool.name == "create_agent")


@pytest.mark.parametrize("levels", [2, 3])
def test_root_and_child_agents_get_the_same_effort_scale_and_no_model(levels: int) -> None:
    root = _spawn_tool(factory.build_strix_agent(is_root=True, effort_levels=levels))
    child = _spawn_tool(factory.make_child_factory(effort_levels=levels)(name="c", skills=[]))

    effort = root.params_json_schema["properties"]["effort"]
    assert effort["enum"] == list(range(1, levels + 1))
    assert effort["description"].startswith("How capable a model")
    assert "effort" in root.params_json_schema["required"]
    assert child.params_json_schema == root.params_json_schema
    assert child.description == root.description


def test_without_the_setting_no_agent_is_asked_for_an_effort() -> None:
    for agent in (
        factory.build_strix_agent(is_root=True),
        factory.make_child_factory()(name="child", skills=[]),
    ):
        schema = _spawn_tool(agent).params_json_schema
        assert "effort" not in schema["properties"]
        assert "effort" not in schema["required"]
    assert "effort" not in create_agent.description.lower()


@pytest.mark.asyncio
async def test_the_effort_reaches_the_spawner_and_the_reply_names_no_model() -> None:
    seen: list[dict[str, Any]] = []

    async def spawner(**kwargs: Any) -> dict[str, Any]:
        seen.append(kwargs)
        return {"success": True, "agent_id": "c1"}

    result = await _call(create_agent, spawner, effort=2)
    await _call(create_agent, spawner)

    assert result == {"success": True, "agent_id": "c1"}
    assert seen[0]["effort"] == 2
    assert "effort" not in seen[1]


# --- running a child on its model ------------------------------------------------


def _child_model(name: str) -> tuple[Any, RunConfig, dict[str, Any]]:
    return (
        lambda **_kwargs: f"agent-on-{name}",
        RunConfig(model=name),
        {LLM_MODEL_KEY: name, "supports_images": name == HIGH},
    )


class _Scan:
    """A coordinator with a root, and every child run recorded instead of started."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.started: dict[str, dict[str, Any]] = {}
        self.coordinator = AgentCoordinator()
        self.sessions: list[Any] = []
        self.root_ctx: dict[str, Any] = {"agent_id": "root", "supports_images": False}
        self.shared: dict[str, Any] = {
            "coordinator": self.coordinator,
            "factory": lambda **_kwargs: "agent-on-main",
            "agents_db_path": tmp_path / "agents.db",
            "sessions_to_close": self.sessions,
            "run_config": RunConfig(model=MAIN),
            "max_turns": 5,
            "interactive": False,
            "child_models": {LOW: _child_model(LOW), HIGH: _child_model(HIGH)},
        }

        async def _run_agent_loop(**kwargs: Any) -> None:
            self.started[kwargs["agent_id"]] = kwargs

        monkeypatch.setattr(execution, "run_agent_loop", _run_agent_loop)

    async def spawn(self, parent_ctx: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        result = await spawn_child_agent(
            **self.shared,
            parent_ctx=parent_ctx,
            name="child",
            task="do it",
            skills=[],
            parent_history=[],
            **kwargs,
        )
        return await self.ran(result["agent_id"])

    async def ran(self, agent_id: str) -> dict[str, Any]:
        task = self.coordinator.runtimes[agent_id].task
        assert task is not None
        await task
        return self.started[agent_id]

    def close(self) -> None:
        for session in self.sessions:
            session.close()


@pytest.fixture
async def scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    scan = _Scan(tmp_path, monkeypatch)
    await scan.coordinator.register("root", "strix", parent_id=None)
    yield scan
    scan.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("models", [(HIGH, LOW), (LOW, HIGH), (HIGH, HIGH)])
async def test_a_child_and_its_own_child_each_run_on_the_model_they_were_given(
    scan: _Scan, models: tuple[str, str]
) -> None:
    child = await scan.spawn(scan.root_ctx, model=models[0])
    grandchild = await scan.spawn(child["context"], model=models[1])

    for run, model in zip((child, grandchild), models, strict=True):
        assert run["agent"] == f"agent-on-{model}"
        assert run["run_config"].model == model
        assert run["context"][LLM_MODEL_KEY] == model
        assert run["context"]["supports_images"] is (model == HIGH)
        assert scan.coordinator.metadata[run["agent_id"]]["model"] == model


@pytest.mark.asyncio
@pytest.mark.parametrize("model", [None, MAIN])
async def test_a_child_with_no_effort_model_runs_on_the_main_model(
    scan: _Scan, model: str | None
) -> None:
    run = await scan.spawn(scan.root_ctx, model=model)

    assert run["agent"] == "agent-on-main"
    assert run["run_config"].model == MAIN
    assert LLM_MODEL_KEY not in run["context"]
    assert run["context"]["supports_images"] is False
    assert "model" not in scan.coordinator.metadata[run["agent_id"]]


@pytest.mark.asyncio
async def test_a_resumed_child_goes_back_on_its_model_unless_it_was_removed(scan: _Scan) -> None:
    for agent_id, model in (("low", LOW), ("gone", "openai/removed"), ("main", None)):
        await scan.coordinator.register(agent_id, agent_id, "root", model=model)

    await respawn_subagents(**scan.shared, parent_ctx=scan.root_ctx, root_id="root")

    models = {aid: (await scan.ran(aid))["run_config"].model for aid in ("low", "gone", "main")}
    assert models == {"low": LOW, "gone": MAIN, "main": MAIN}
    assert {aid: scan.coordinator.runtimes[aid].model for aid in models} == models
    assert scan.started["low"]["agent"] == f"agent-on-{LOW}"
    assert scan.started["low"]["context"][LLM_MODEL_KEY] == LOW
    assert LLM_MODEL_KEY not in scan.started["gone"]["context"]


@pytest.mark.asyncio
async def test_compaction_summarizes_through_the_agents_own_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    async def _maybe_compact(_session: Any, **kwargs: Any) -> bool:
        seen.update(kwargs)
        return False

    monkeypatch.setattr(execution, "maybe_compact", _maybe_compact)
    run_config = RunConfig(model=HIGH, model_provider=MagicMock())

    await execution._compact_session(MagicMock(), MagicMock(), run_config, force=False)

    assert seen["provider"] is run_config.model_provider


# --- usage and cost --------------------------------------------------------------

_UNPRICED = "gateway/unpriced-model"
_USAGE = Usage(requests=1, input_tokens=1000, output_tokens=1000, total_tokens=2000)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("context", "expected"),
    [({"agent_id": "a"}, MAIN), ({"agent_id": "a", LLM_MODEL_KEY: HIGH}, HIGH)],
)
async def test_usage_is_recorded_against_the_model_the_agent_ran_on(
    context: dict[str, Any], expected: str
) -> None:
    state = MagicMock()
    state.get_total_llm_cost.return_value = 0.0
    ctx = MagicMock(context=context)

    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        await ReportUsageHooks(model=MAIN).on_llm_end(ctx, MagicMock(), MagicMock(usage=Usage()))

    assert state.record_sdk_usage.call_args.kwargs["model"] == expected


def _ledger_with_an_unpriced_child(monkeypatch: pytest.MonkeyPatch) -> LLMUsageLedger:
    """The main model is priced by hand; a child's effort model has no price at all."""
    monkeypatch.setattr(usage_module, "_configured_prices", lambda: (MAIN, (1.0, 1.0, None, None)))
    ledger = LLMUsageLedger()
    ledger.record(agent_id="root", usage=_USAGE, model=MAIN)
    ledger.record(agent_id="child", usage=_USAGE, model=_UNPRICED)
    return ledger


def test_an_unpriced_effort_model_gets_its_token_share_of_the_observed_cost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger = _ledger_with_an_unpriced_child(monkeypatch)
    main_only = ledger.total_cost

    ledger.record_observed_cost(4.0)

    assert ledger.total_cost == pytest.approx(main_only + 2.0)


def test_a_resumed_scan_keeps_charging_an_unpriced_effort_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger = _ledger_with_an_unpriced_child(monkeypatch)
    ledger.record_observed_cost(2.0)
    resumed = LLMUsageLedger()
    resumed.hydrate(ledger.to_record())
    assert resumed.total_cost == ledger.total_cost

    for current in (ledger, resumed):
        # The additional charge belongs to calls made after the resume boundary.
        current.record(agent_id="root", usage=_USAGE, model=MAIN)
        current.record(agent_id="child", usage=_USAGE, model=_UNPRICED)
        current.record_observed_cost(4.0)

    assert resumed.total_cost == ledger.total_cost == pytest.approx(3.004)


# --- preflight -------------------------------------------------------------------


def test_each_effort_model_is_checked_once_before_the_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    checked: list[str] = []

    async def fake_request(_model: Any, *, model_name: str, **_kwargs: Any) -> None:
        checked.append(model_name)
        if model_name == HIGH:
            raise RuntimeError("no such model")

    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setattr(scan_setup, "preflight_request", fake_request)
    settings = _settings([LOW, MAIN, LOW, HIGH])

    with pytest.raises(scan_setup.ModelConnectionError) as excinfo:
        asyncio.run(scan_setup.preflight_model_connection(MAIN, settings=settings))

    assert excinfo.value.model_name == HIGH
    assert sorted(checked) == sorted([MAIN, LOW, HIGH])
