"""Tests for running the root agent on its own model (``STRIX_ROOT_LLM``)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest
from agents import OpenAIChatCompletionsModel, OpenAIResponsesModel, RunConfig
from agents.usage import Usage

from strix.config.models import (
    provider_for_model,
    resolve_api_type,
    resolve_root_model,
    uses_chat_completions_tool_schema,
)
from strix.config.settings import LlmSettings, Settings
from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.core.execution import spawn_child_agent
from strix.core.hooks import LLM_MODEL_KEY, SUBAGENT_CONTEXT_KEY, ReportUsageHooks
from strix.report import usage as usage_module
from strix.report.usage import LLMUsageLedger


if TYPE_CHECKING:
    from pathlib import Path


MAIN = "openai/gpt-5-mini"
ROOT = "openai/gpt-5"


def _settings(root_model: str | None) -> Settings:
    return Settings(llm=LlmSettings(STRIX_LLM=MAIN, STRIX_ROOT_LLM=root_model))


@pytest.mark.parametrize("configured", [None, "", "  ", MAIN, f" {MAIN} "])
def test_no_second_model_means_no_separate_root_model(configured: str | None) -> None:
    assert resolve_root_model(MAIN, _settings(configured)) == ""


@pytest.mark.asyncio
async def test_child_gets_the_scan_model_values_in_place_of_the_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[dict[str, Any]] = []

    async def _run_agent_loop(**kwargs: Any) -> None:
        started.append(kwargs)

    monkeypatch.setattr(execution, "run_agent_loop", _run_agent_loop)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    sessions: list[Any] = []

    result = await spawn_child_agent(
        coordinator=coordinator,
        factory=lambda **_kwargs: "child-agent",
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=sessions,
        run_config=RunConfig(model=MAIN),
        max_turns=5,
        interactive=False,
        parent_ctx={
            "agent_id": "root",
            LLM_MODEL_KEY: ROOT,
            "supports_images": True,
            SUBAGENT_CONTEXT_KEY: {LLM_MODEL_KEY: MAIN, "supports_images": False},
        },
        name="child",
        task="do it",
        skills=[],
        parent_history=[],
    )
    task = coordinator.runtimes[result["agent_id"]].task
    assert task is not None
    await task
    for session in sessions:
        session.close()

    (call,) = started
    assert call["context"][LLM_MODEL_KEY] == MAIN
    assert call["context"]["supports_images"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("context", "expected"),
    [({"agent_id": "a"}, MAIN), ({"agent_id": "a", LLM_MODEL_KEY: ROOT}, ROOT)],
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


def test_unpriced_root_gets_its_token_share_of_the_observed_cost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(usage_module, "_configured_prices", lambda: {MAIN: (1.0, 1.0, None)})
    ledger = LLMUsageLedger()
    usage = Usage(requests=1, input_tokens=1000, output_tokens=1000, total_tokens=2000)
    ledger.record(agent_id="child", usage=usage, model=MAIN)
    ledger.record(agent_id="root", usage=usage, model="gateway/unpriced-model")
    main_only = ledger.total_cost

    ledger.record_observed_cost(4.0)

    assert ledger.total_cost == pytest.approx(main_only + 2.0)


@pytest.mark.asyncio
async def test_compaction_summarizes_through_the_agents_own_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    async def _maybe_compact(_session: Any, **kwargs: Any) -> bool:
        seen.update(kwargs)
        return False

    monkeypatch.setattr(execution, "maybe_compact", _maybe_compact)
    run_config = RunConfig(model=ROOT, model_provider=MagicMock())

    await execution._compact_session(MagicMock(), MagicMock(), run_config, force=False)

    assert seen["provider"] is run_config.model_provider


def test_a_resumed_scan_keeps_charging_an_unpriced_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(usage_module, "_configured_prices", lambda: {MAIN: (1.0, 1.0, None)})
    usage = Usage(requests=1, input_tokens=1000, output_tokens=1000, total_tokens=2000)
    ledger = LLMUsageLedger()
    ledger.record(agent_id="child", usage=usage, model=MAIN)
    ledger.record(agent_id="root", usage=usage, model="gateway/unpriced-model")
    ledger.record_observed_cost(2.0)
    resumed = LLMUsageLedger()
    resumed.hydrate(ledger.to_record())
    assert resumed.total_cost == ledger.total_cost

    ledger.record_observed_cost(4.0)
    resumed.record_observed_cost(4.0)

    assert resumed.total_cost == ledger.total_cost == pytest.approx(3.002)


def test_root_prices_set_by_hand_cost_the_root_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = Settings(
        llm=LlmSettings(
            STRIX_LLM=MAIN,
            STRIX_LLM_INPUT_COST_PER_MTOK=1,
            STRIX_LLM_OUTPUT_COST_PER_MTOK=1,
            STRIX_ROOT_LLM="gateway/unpriced-model",
            STRIX_ROOT_LLM_INPUT_COST_PER_MTOK=10,
            STRIX_ROOT_LLM_OUTPUT_COST_PER_MTOK=20,
        )
    )
    monkeypatch.setattr(usage_module, "load_settings", lambda: settings)
    ledger = LLMUsageLedger()
    usage = Usage(requests=1, input_tokens=1000, output_tokens=1000, total_tokens=2000)

    ledger.record(agent_id="child", usage=usage, model=MAIN)
    ledger.record(agent_id="root", usage=usage, model="gateway/unpriced-model")

    costs = {agent["agent_id"]: agent["cost"] for agent in ledger.to_record()["agents"]}
    assert costs == {"child": pytest.approx(0.002), "root": pytest.approx(0.03)}
    assert ledger.total_cost == pytest.approx(0.032)


def test_a_root_model_is_resolved_and_an_override_wins() -> None:
    assert resolve_root_model(MAIN, _settings(f" {ROOT} ")) == ROOT
    assert resolve_root_model(MAIN, _settings(ROOT), "openai/other") == "openai/other"


@pytest.mark.parametrize(
    ("main", "root"),
    [
        (MAIN, "anthropic/claude-sonnet-4-5"),
        (MAIN, "chatgpt/gpt-5"),
        ("chatgpt/gpt-5", ROOT),
        ("openrouter/openai/gpt-5", ROOT),
    ],
)
def test_root_on_another_provider_is_refused(main: str, root: str) -> None:
    """The root is called with the main model's key, which must not go elsewhere."""
    settings = Settings(llm=LlmSettings(STRIX_LLM=main, LLM_API_BASE="https://gw.example/v1"))
    no_base = Settings(llm=LlmSettings(STRIX_LLM=main, LLM_API_BASE=None))

    with pytest.raises(ValueError, match="different provider"):
        resolve_root_model(main, no_base, root)
    # One LLM_API_BASE serves every model, but never a subscription model.
    if "chatgpt/" in main + root:
        with pytest.raises(ValueError, match="different provider"):
            resolve_root_model(main, settings, root)
    else:
        assert resolve_root_model(main, settings, root) == root


@pytest.mark.parametrize(
    ("main", "root"),
    [(MAIN, "gpt-5"), ("openrouter/a/b", "litellm/openrouter/c/d"), ("chatgpt/gpt-5", "chatgpt/x")],
)
def test_root_on_the_same_provider_is_accepted(main: str, root: str) -> None:
    settings = Settings(llm=LlmSettings(STRIX_LLM=main, LLM_API_BASE=None))

    assert resolve_root_model(main, settings, root) == root


@pytest.mark.parametrize(
    ("root", "api_type", "expected"),
    [
        (ROOT, None, OpenAIResponsesModel),
        (ROOT, "chat_completions", OpenAIChatCompletionsModel),
        ("openai/my-private-model", None, OpenAIChatCompletionsModel),
    ],
)
def test_root_client_and_root_tools_use_the_root_models_api_route(
    monkeypatch: pytest.MonkeyPatch, root: str, api_type: Any, expected: type
) -> None:
    """The process-wide route is the main model's; the root's is worked out for its own model."""
    monkeypatch.setenv("OPENAI_API_KEY", "main-key")
    settings = Settings(llm=LlmSettings(STRIX_LLM=MAIN, STRIX_API_TYPE=api_type))

    model: Any = provider_for_model(root, settings).get_model(root)
    while hasattr(model, "_inner"):
        model = model._inner

    assert isinstance(model, expected)
    assert uses_chat_completions_tool_schema(root, settings) is (
        expected is OpenAIChatCompletionsModel
    )
    assert resolve_api_type(MAIN, settings) == (api_type or "responses")
