"""LiteLLM model-name resolution for local cost estimates."""

from __future__ import annotations

from functools import lru_cache
from typing import Any, cast


# Providers whose ``litellm.get_llm_provider`` kicks off an interactive OAuth
# device-code flow (blocking network poll). Prefer non-authenticating peers on
# price ties, and pass ``custom_llm_provider`` into ``completion_cost`` so cost
# calculation never calls ``get_llm_provider``.
AUTHENTICATING_LITELLM_PROVIDERS: frozenset[str] = frozenset({"github_copilot", "chatgpt"})


def _entry_provider(key: str, entry: object) -> str | None:
    if isinstance(entry, dict):
        provider = entry.get("litellm_provider")
        if isinstance(provider, str) and provider:
            return provider
    prefix, sep, _ = key.partition("/")
    return prefix if sep and prefix else None


def litellm_provider_for(model: str) -> str | None:
    """Return LiteLLM's ``custom_llm_provider`` for ``model`` without triggering auth."""
    try:
        import litellm

        model_cost = cast(
            "dict[str, dict[str, Any]]",
            getattr(litellm, "model_cost"),  # noqa: B009
        )
        return _entry_provider(model, model_cost.get(model))
    except Exception:  # noqa: BLE001
        return None


@lru_cache(maxsize=512)
def resolve_litellm_model(model: str) -> str | None:
    """Return a provider-qualified model name that LiteLLM can price."""
    try:
        import litellm

        normalized = model.strip()
        for prefix in ("litellm/", "any-llm/", "openai/"):
            if normalized.startswith(prefix):
                normalized = normalized.removeprefix(prefix)
                break
        if not normalized:
            return None

        model_cost = cast(
            "dict[str, dict[str, Any]]",
            getattr(litellm, "model_cost"),  # noqa: B009
        )
        bare_entry = model_cost.get(normalized)
        if "/" not in normalized and isinstance(bare_entry, dict):
            provider = bare_entry.get("litellm_provider")
            if isinstance(provider, str) and provider:
                return f"{provider}/{normalized}"
        if "/" in normalized and isinstance(bare_entry, dict):
            return normalized

        names = [normalized]
        if "/" in normalized:
            names.append(normalized.rsplit("/", 1)[-1])
        for name in names:
            matches = sorted(key for key in model_cost if key.endswith(f"/{name}"))
            if not matches:
                continue
            prices = {
                (
                    model_cost[key].get("input_cost_per_token"),
                    model_cost[key].get("output_cost_per_token"),
                )
                for key in matches
                if isinstance(model_cost.get(key), dict)
            }
            if len(matches) == 1 or len(prices) == 1:
                matches.sort(
                    key=lambda key: (
                        _entry_provider(key, model_cost.get(key))
                        in AUTHENTICATING_LITELLM_PROVIDERS,
                        key,
                    )
                )
                return matches[0]
        return None  # noqa: TRY300
    except Exception:  # noqa: BLE001
        return None
