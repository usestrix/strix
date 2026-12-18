"""Tests for model-aware token budgets."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from strix.config import load_settings, loader
from strix.llm import context_budget


if TYPE_CHECKING:
    from collections.abc import Iterator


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


def test_context_window_unmapped_uses_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    context_budget._model_info.cache_clear()

    def _raise(_model: str) -> dict[str, int]:
        raise ValueError("This model isn't mapped yet.")

    monkeypatch.setattr("litellm.get_model_info", _raise)
    expected = load_settings().context.fallback_context_tokens
    assert context_budget.context_window("totally-made-up-model") == expected
    context_budget._model_info.cache_clear()


@pytest.fixture
def _unmapped_model(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def _raise(_model: str) -> dict[str, int]:
        raise ValueError("This model isn't mapped yet.")

    monkeypatch.setattr("litellm.get_model_info", _raise)
    monkeypatch.delenv("STRIX_CONTEXT_FALLBACK_OUTPUT_TOKENS", raising=False)
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", None)
    context_budget._model_info.cache_clear()
    yield
    context_budget._model_info.cache_clear()


def test_output_limit_unmapped_uses_default_fallback(_unmapped_model: None) -> None:
    assert context_budget.output_limit("totally-made-up-model") == 8_192


def test_output_limit_unmapped_fallback_is_configurable(
    monkeypatch: pytest.MonkeyPatch, _unmapped_model: None
) -> None:
    monkeypatch.setenv("STRIX_CONTEXT_FALLBACK_OUTPUT_TOKENS", "32768")
    assert context_budget.output_limit("openai/totally-made-up-model") == 32_768


def test_output_limit_known_model_ignores_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_CONTEXT_FALLBACK_OUTPUT_TOKENS", "32768")
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", None)
    context_budget._model_info.cache_clear()

    def _model_info(_model: str) -> dict[str, int]:
        return {"max_input_tokens": 128_000, "max_output_tokens": 16_384}

    monkeypatch.setattr("litellm.get_model_info", _model_info)
    try:
        assert context_budget.output_limit("gpt-4o") == 16_384
    finally:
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
