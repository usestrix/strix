"""Tests for model-aware token budgets."""

from __future__ import annotations

from typing import TYPE_CHECKING

from strix.config import load_settings
from strix.llm import context_budget


if TYPE_CHECKING:
    import pytest


def test_context_window_known_model() -> None:
    # gpt-4o is mapped by LiteLLM at 128k input tokens.
    assert context_budget.context_window("gpt-4o") == 128_000


def test_context_window_strips_provider_prefix() -> None:
    assert context_budget.context_window("openai/gpt-4o") == 128_000


def test_context_window_chatgpt_prefix_skips_provider_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context_budget._model_info.cache_clear()
    calls: list[str] = []

    def _model_info(model: str) -> dict[str, int]:
        calls.append(model)
        return {"max_input_tokens": 1_050_000, "max_output_tokens": 128_000}

    monkeypatch.setattr("litellm.get_model_info", _model_info)
    try:
        assert context_budget.context_window("chatgpt/gpt-5.6-luna") == 1_050_000
        assert calls == ["gpt-5.6-luna"]
    finally:
        context_budget._model_info.cache_clear()


def test_context_window_claude_code_prefix_uses_slug(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A claude-code/ model must look up the bare slug (which LiteLLM knows),
    # never the wrapped name (which prints "Provider List" noise and fails).
    context_budget._model_info.cache_clear()
    calls: list[str] = []

    def _model_info(model: str) -> dict[str, int]:
        calls.append(model)
        return {"max_input_tokens": 1_000_000, "max_output_tokens": 128_000}

    monkeypatch.setattr("litellm.get_model_info", _model_info)
    try:
        assert context_budget.context_window("claude-code/claude-opus-4-8") == 1_000_000
        assert calls == ["claude-opus-4-8"]
    finally:
        context_budget._model_info.cache_clear()


def test_claude_code_alias_gets_the_full_models_budget() -> None:
    # `claude-code/opus` and `claude-code/sonnet` name the model by a CLI alias
    # LiteLLM has no entry for. They used to fall through to the unmapped-model
    # fallbacks, a fifth of the context and a sixteenth of the output the same
    # model gets under its full ID.
    context_budget._model_info.cache_clear()
    try:
        for alias, full in (("opus", "claude-opus-5"), ("sonnet", "claude-sonnet-5")):
            assert context_budget.context_window(f"claude-code/{alias}") == 1_000_000
            assert context_budget.output_limit(f"claude-code/{alias}") == 128_000
            assert context_budget.context_window(
                f"claude-code/{alias}"
            ) == context_budget.context_window(f"claude-code/{full}")
    finally:
        context_budget._model_info.cache_clear()


def test_claude_code_alias_is_resolved_before_the_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context_budget._model_info.cache_clear()
    calls: list[str] = []

    def _model_info(model: str) -> dict[str, int]:
        calls.append(model)
        return {"max_input_tokens": 1_000_000, "max_output_tokens": 128_000}

    monkeypatch.setattr("litellm.get_model_info", _model_info)
    try:
        context_budget.context_window("claude-code/opus")
        context_budget.context_window("claude-code/Sonnet")
        assert calls == ["claude-opus-5", "claude-sonnet-5"]
    finally:
        context_budget._model_info.cache_clear()


def test_alias_is_only_resolved_under_the_claude_code_prefix() -> None:
    # A bare "opus" on another route is that route's model name, not ours.
    assert context_budget._lookup_key("ollama/opus") == "opus"
    assert context_budget._lookup_key("opus") == "opus"
    assert context_budget._lookup_key("claude-code/claude-opus-4-8") == "claude-opus-4-8"


def test_context_window_unmapped_uses_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    context_budget._model_info.cache_clear()

    def _raise(_model: str) -> dict[str, int]:
        raise ValueError("This model isn't mapped yet.")

    monkeypatch.setattr("litellm.get_model_info", _raise)
    expected = load_settings().context.fallback_context_tokens
    assert context_budget.context_window("totally-made-up-model") == expected
    context_budget._model_info.cache_clear()


def test_count_tokens_fallback_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def _raise(**_kwargs: object) -> int:
        raise RuntimeError("no tokenizer")

    monkeypatch.setattr("litellm.token_counter", _raise)
    # Falls back to UTF-8 byte length (upper bound on tokens).
    assert context_budget.count_tokens("weird-model", "x" * 400) == 400
    assert context_budget.count_tokens("weird-model", "😀" * 10) == 40


def test_count_tokens_empty_is_zero() -> None:
    assert context_budget.count_tokens("gpt-4o", "") == 0
