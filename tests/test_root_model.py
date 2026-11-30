"""The root agent's own model, key, reasoning effort and prices (``STRIX_ROOT_LLM``)."""

from __future__ import annotations

import asyncio
import json
import sys
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest
from agents.extensions.models.litellm_model import LitellmModel
from agents.usage import Usage

from strix.config import loader
from strix.config.models import resolve_root_model, root_provider
from strix.core.hooks import ReportUsageHooks
from strix.interface import scan_setup
from strix.interface.cli_args import parse_arguments
from strix.report.usage import LLMUsageLedger


if TYPE_CHECKING:
    from pathlib import Path


_ENV = (
    "STRIX_LLM",
    "LLM_API_KEY",
    "OPENAI_API_KEY",
    "LLM_API_BASE",
    "OPENAI_API_BASE",
    "OPENAI_BASE_URL",
    "LITELLM_BASE_URL",
    "OLLAMA_API_BASE",
    "STRIX_API_TYPE",
    "STRIX_FORCE_API",
    "STRIX_REASONING_EFFORT",
    "STRIX_LLM_INPUT_COST_PER_MTOK",
    "STRIX_LLM_OUTPUT_COST_PER_MTOK",
    "STRIX_LLM_CACHED_INPUT_COST_PER_MTOK",
    "STRIX_ROOT_LLM",
    "ROOT_LLM_API_KEY",
    "STRIX_ROOT_REASONING_EFFORT",
    "STRIX_ROOT_LLM_INPUT_COST_PER_MTOK",
    "STRIX_ROOT_LLM_OUTPUT_COST_PER_MTOK",
    "STRIX_ROOT_LLM_CACHED_INPUT_COST_PER_MTOK",
)

MAIN = "openrouter/z-ai/glm-5.3"
ROOT = "openrouter/anthropic/claude-opus-4.7"


@pytest.fixture(autouse=True)
def _isolated_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in _ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("STRIX_LLM", MAIN)
    monkeypatch.setenv("LLM_API_KEY", "main-key")
    monkeypatch.setattr(loader, "_override", tmp_path / "config.json")
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_run_overrides", {})


def _usage(input_tokens: int, output_tokens: int = 0) -> Usage:
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = input_tokens
    usage.output_tokens = output_tokens
    usage.total_tokens = input_tokens + output_tokens
    return usage


# --------------------------------------------------------------------------- #
# resolve_root_model
# --------------------------------------------------------------------------- #
def test_no_root_settings_leaves_the_root_on_the_main_model() -> None:
    assert resolve_root_model(MAIN, loader.load_settings()) is None


def test_root_model_falls_back_to_the_main_key_and_effort(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_ROOT_LLM", ROOT)
    monkeypatch.setenv("STRIX_REASONING_EFFORT", "low")

    root = resolve_root_model(MAIN, loader.load_settings())

    assert root is not None
    assert (root.name, root.api_key, root.reasoning_effort) == (ROOT, "main-key", "low")


def test_root_key_and_effort_override_the_main_ones(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_ROOT_LLM", ROOT)
    monkeypatch.setenv("ROOT_LLM_API_KEY", " root-key ")
    monkeypatch.setenv("STRIX_ROOT_REASONING_EFFORT", "XHIGH")

    root = resolve_root_model(MAIN, loader.load_settings())

    assert root is not None
    assert (root.api_key, root.reasoning_effort) == ("root-key", "xhigh")
    assert "root-key" not in repr(root)


def test_root_key_alone_runs_the_main_model_under_that_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ROOT_LLM_API_KEY", "root-key")

    root = resolve_root_model(MAIN, loader.load_settings())

    assert root is not None
    assert (root.name, root.api_key) == (MAIN, "root-key")


def test_root_model_equal_to_the_main_model_is_not_an_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_ROOT_LLM", f" {MAIN} ")

    assert resolve_root_model(MAIN, loader.load_settings()) is None


def test_explicit_override_wins_over_the_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_ROOT_LLM", ROOT)

    root = resolve_root_model(MAIN, loader.load_settings(), "openai/gpt-4o")

    assert root is not None
    assert root.name == "openai/gpt-4o"


@pytest.mark.parametrize(
    ("main", "root"),
    [(MAIN, "chatgpt/gpt-5.4"), ("chatgpt/gpt-5.4", ROOT)],
)
def test_subscription_and_api_key_models_cannot_be_mixed(
    monkeypatch: pytest.MonkeyPatch, main: str, root: str
) -> None:
    monkeypatch.setenv("STRIX_ROOT_LLM", root)

    with pytest.raises(RuntimeError, match="STRIX_ROOT_LLM"):
        resolve_root_model(main, loader.load_settings())


def test_subscription_root_ignores_the_root_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROOT_LLM_API_KEY", "root-key")

    assert resolve_root_model("chatgpt/gpt-5.4", loader.load_settings()) is None


# --------------------------------------------------------------------------- #
# root_provider
# --------------------------------------------------------------------------- #
def test_root_provider_binds_the_root_key_to_the_main_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_ROOT_LLM", ROOT)
    monkeypatch.setenv("ROOT_LLM_API_KEY", "root-key")
    monkeypatch.setenv("LLM_API_BASE", "https://gateway.example/v1")
    settings = loader.load_settings()
    root = resolve_root_model(MAIN, settings)
    assert root is not None

    provider = root_provider(root, settings)
    model: Any = provider.get_model(root.name)
    while not isinstance(model, LitellmModel):
        model = model._inner if hasattr(model, "_inner") else model._model

    assert (model.model, model.api_key, model.base_url) == (
        ROOT,
        "root-key",
        "https://gateway.example/v1",
    )


@pytest.mark.parametrize(
    ("api_type", "expected"), [("responses", True), ("chat_completions", False)]
)
def test_root_provider_resolves_its_own_openai_route(
    monkeypatch: pytest.MonkeyPatch, api_type: str, expected: bool
) -> None:
    monkeypatch.setenv("STRIX_ROOT_LLM", "openai/gpt-4o")
    monkeypatch.setenv("STRIX_API_TYPE", api_type)
    settings = loader.load_settings()
    root = resolve_root_model(MAIN, settings)
    assert root is not None

    with patch("strix.config.models.MultiProvider.__init__", return_value=None) as init:
        root_provider(root, settings)

    assert init.call_args.kwargs["openai_use_responses"] is expected
    assert init.call_args.kwargs["openai_api_key"] == "main-key"


# --------------------------------------------------------------------------- #
# settings: environment, config file, --root-model
# --------------------------------------------------------------------------- #
def test_root_settings_load_from_the_config_file(tmp_path: Path) -> None:
    (tmp_path / "config.json").write_text(
        json.dumps({"env": {"STRIX_ROOT_LLM": ROOT, "ROOT_LLM_API_KEY": "file-key"}}),
        encoding="utf-8",
    )

    root = loader.load_settings().root

    assert (root.model, root.api_key) == (ROOT, "file-key")


def test_root_model_flag_wins_over_env_and_is_not_persisted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("STRIX_ROOT_LLM", "openai/from-env")
    monkeypatch.setenv("ROOT_LLM_API_KEY", "root-key")
    monkeypatch.setattr(sys, "argv", ["strix", "-t", "https://example.com", "--root-model", ROOT])

    parse_arguments()

    root = loader.load_settings().root
    assert (root.model, root.api_key) == (ROOT, "root-key")
    loader.persist_current()
    saved = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))["env"]
    assert saved["STRIX_ROOT_LLM"] == "openai/from-env"


def test_blank_root_model_flag_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["strix", "-t", "https://example.com", "--root-model", " "])

    with pytest.raises(SystemExit):
        parse_arguments()


# --------------------------------------------------------------------------- #
# usage and prices
# --------------------------------------------------------------------------- #
def test_hooks_record_the_root_model_for_the_root_agent_only() -> None:
    hooks = ReportUsageHooks(model=MAIN, root_model=ROOT)
    state = MagicMock()
    state.get_total_llm_cost.return_value = 0.0
    response: Any = MagicMock()

    async def _run() -> None:
        for agent_id, parent_id in (("root", None), ("child", "root")):
            context: Any = MagicMock()
            context.context = {"agent_id": agent_id, "parent_id": parent_id}
            await hooks.on_llm_end(context, MagicMock(), response)

    with patch("strix.core.hooks.get_global_report_state", return_value=state):
        asyncio.run(_run())

    recorded = [
        (call.kwargs["agent_id"], call.kwargs["model"], call.kwargs["is_root"])
        for call in state.record_sdk_usage.call_args_list
    ]
    assert recorded == [("root", ROOT, True), ("child", MAIN, False)]


def test_root_prices_apply_to_the_root_agent_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_LLM", "gateway/unpriced-model")
    monkeypatch.setenv("STRIX_LLM_INPUT_COST_PER_MTOK", "2")
    monkeypatch.setenv("STRIX_LLM_OUTPUT_COST_PER_MTOK", "8")
    monkeypatch.setenv("STRIX_ROOT_LLM_INPUT_COST_PER_MTOK", "20")
    monkeypatch.setenv("STRIX_ROOT_LLM_OUTPUT_COST_PER_MTOK", "80")
    ledger = LLMUsageLedger()

    ledger.record(
        agent_id="root", usage=_usage(1000, 200), model="gateway/unpriced-root", is_root=True
    )
    ledger.record(agent_id="child", usage=_usage(1000, 200), model="gateway/unpriced-model")

    costs = {agent["agent_id"]: agent["cost"] for agent in ledger.to_record()["agents"]}
    assert costs == {"root": 0.036, "child": 0.0036}
    assert ledger.total_cost == 0.0396


def test_root_on_the_main_model_uses_main_prices_without_root_prices(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_LLM", "gateway/unpriced-model")
    monkeypatch.setenv("STRIX_LLM_INPUT_COST_PER_MTOK", "2")
    ledger = LLMUsageLedger()

    ledger.record(agent_id="root", usage=_usage(1000), model="gateway/unpriced-model", is_root=True)

    assert ledger.total_cost == 0.002


def test_root_prices_survive_a_resume(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_ROOT_LLM_INPUT_COST_PER_MTOK", "20")
    ledger = LLMUsageLedger()
    ledger.record(agent_id="root", usage=_usage(1000), model="gateway/unpriced-root", is_root=True)

    resumed = LLMUsageLedger()
    resumed.hydrate(ledger.to_record())
    resumed.record(agent_id="root", usage=_usage(1000), model="gateway/unpriced-root")

    assert resumed.total_cost == 0.04


# --------------------------------------------------------------------------- #
# preflight
# --------------------------------------------------------------------------- #
def _patch_preflight(monkeypatch: pytest.MonkeyPatch, fail_on: str | None = None) -> list[str]:
    seen: list[str] = []

    async def _request(_model: Any, *, model_name: str, **_kwargs: Any) -> None:
        seen.append(model_name)
        if model_name == fail_on:
            raise RuntimeError("401 unauthorized")

    monkeypatch.setattr(scan_setup, "preflight_request", _request)
    monkeypatch.setattr("strix.config.models.configure_sdk_model_defaults", lambda _settings: None)
    return seen


def test_preflight_verifies_the_root_model_too(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_ROOT_LLM", ROOT)
    seen = _patch_preflight(monkeypatch)

    asyncio.run(scan_setup.preflight_model_connection(MAIN, settings=loader.load_settings()))

    assert seen == [MAIN, ROOT]


def test_preflight_names_the_root_model_when_it_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_ROOT_LLM", ROOT)
    _patch_preflight(monkeypatch, fail_on=ROOT)

    with pytest.raises(scan_setup.ModelConnectionError) as raised:
        asyncio.run(scan_setup.preflight_model_connection(MAIN, settings=loader.load_settings()))

    assert raised.value.model_name == ROOT


def test_preflight_skips_the_root_request_without_a_root_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _patch_preflight(monkeypatch)

    asyncio.run(scan_setup.preflight_model_connection(MAIN, settings=loader.load_settings()))

    assert seen == [MAIN]


def test_non_ascii_root_key_is_rejected_before_any_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ROOT_LLM_API_KEY", "root-k\u00e9y")

    with pytest.raises(ValueError, match="ROOT_LLM_API_KEY"):
        scan_setup.check_header_safe_credentials(loader.load_settings())
