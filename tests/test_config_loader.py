"""Tests for strix.config.loader: JSON overrides, alias resolution, persistence."""

from __future__ import annotations

import json
import multiprocessing
import os
from typing import TYPE_CHECKING

import pytest
from pydantic import AliasChoices, Field, ValidationError
from pydantic.fields import FieldInfo

from strix.config import loader
from strix.config.settings import ContextSettings
from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from multiprocessing.synchronize import Event
    from pathlib import Path


_LLM_ENV_KEYS = [
    "STRIX_ACTION_APPROVALS",
    "STRIX_ACTION_APPROVAL_MODE",
    "STRIX_ACTION_APPROVAL_TOOLS",
    "STRIX_ACTION_APPROVAL_MODEL",
    "STRIX_ACTION_APPROVAL_THRESHOLD",
    "STRIX_ACTION_APPROVAL_TIMEOUT_SECONDS",
    "STRIX_ACTION_APPROVAL_ON_TIMEOUT",
    "ACTION_APPROVAL_API_KEY",
    "ACTION_APPROVAL_API_BASE",
    "STRIX_LLM",
    "STRIX_EFFORT_LLMS",
    "LLM_API_KEY",
    "OPENAI_API_KEY",
    "LLM_API_BASE",
    "OPENAI_API_BASE",
    "OPENAI_BASE_URL",
    "LITELLM_BASE_URL",
    "OLLAMA_API_BASE",
    "STRIX_REASONING_EFFORT",
    "STRIX_FORCE_REQUIRED_TOOL_CHOICE",
    "LLM_TIMEOUT",
    "PERPLEXITY_API_KEY",
    "EXA_API_KEY",
    "STRIX_WEB_SEARCH_PROVIDER",
    # RuntimeSettings
    "STRIX_IMAGE",
    "STRIX_RUNTIME_BACKEND",
    # TelemetrySettings
    "STRIX_TELEMETRY",
    # JSON-object settings
    "LLM_EXTRA_HEADERS",
    "LLM_EXTRA_BODY",
    "STRIX_DEDUPE_MODEL",
    "DEDUPE_LLM_EXTRA_HEADERS",
    "DEDUPE_LLM_EXTRA_BODY",
]


@pytest.fixture(autouse=True)
def _reset_loader_state(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reset module globals and clear known env vars for deterministic runs."""
    for key in _LLM_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", None)


# --------------------------------------------------------------------------- #
# _read_json_overrides
# --------------------------------------------------------------------------- #


def test_read_json_overrides_missing_file(tmp_path: Path) -> None:
    assert loader._read_json_overrides(tmp_path / "nope.json") == {}


def test_read_json_overrides_corrupt_json(tmp_path: Path) -> None:
    path = tmp_path / "cli-config.json"
    path.write_text("{not valid json", encoding="utf-8")
    assert loader._read_json_overrides(path) == {}


def test_read_json_overrides_non_dict_env(tmp_path: Path) -> None:
    path = tmp_path / "cli-config.json"
    path.write_text(json.dumps({"env": ["not", "a", "dict"]}), encoding="utf-8")
    assert loader._read_json_overrides(path) == {}


def test_read_json_overrides_maps_to_nested_settings(tmp_path: Path) -> None:
    path = tmp_path / "cli-config.json"
    path.write_text(
        json.dumps({"env": {"STRIX_LLM": "my-model", "PERPLEXITY_API_KEY": "pk"}}),
        encoding="utf-8",
    )
    assert loader._read_json_overrides(path) == {
        "llm": {"model": "my-model"},
        "integrations": {"perplexity_api_key": "pk"},
    }


def test_read_json_overrides_maps_exa_and_provider(tmp_path: Path) -> None:
    path = tmp_path / "cli-config.json"
    path.write_text(
        json.dumps({"env": {"EXA_API_KEY": "exa-key", "STRIX_WEB_SEARCH_PROVIDER": "exa"}}),
        encoding="utf-8",
    )
    assert loader._read_json_overrides(path) == {
        "integrations": {"exa_api_key": "exa-key", "web_search_provider": "exa"},
    }


def test_read_json_overrides_skips_keys_already_in_environ(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_LLM", "from-env")
    path = tmp_path / "cli-config.json"
    path.write_text(json.dumps({"env": {"STRIX_LLM": "from-file"}}), encoding="utf-8")
    # env wins -> the JSON value is not surfaced as an init kwarg.
    assert loader._read_json_overrides(path) == {}


def test_read_json_overrides_env_wins_across_field_aliases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # api_key resolves from AliasChoices("LLM_API_KEY", "OPENAI_API_KEY"). The env
    # sets one alias while the persisted file holds another. Env must still win, so
    # the stale file value must not be surfaced as an init kwarg (which outranks env).
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env")
    path = tmp_path / "cli-config.json"
    path.write_text(json.dumps({"env": {"LLM_API_KEY": "sk-file"}}), encoding="utf-8")
    assert loader._read_json_overrides(path) == {}


def test_read_json_overrides_env_wins_case_insensitively(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Settings use case_sensitive=False, so a lowercase env var also counts as set.
    monkeypatch.setenv("strix_llm", "from-env")
    path = tmp_path / "cli-config.json"
    path.write_text(json.dumps({"env": {"STRIX_LLM": "from-file"}}), encoding="utf-8")
    assert loader._read_json_overrides(path) == {}


def test_read_json_overrides_uses_json_when_no_alias_in_environ(tmp_path: Path) -> None:
    # No alias of api_key is set in the environment -> the file value is used, even
    # when it is stored under a non-first alias.
    path = tmp_path / "cli-config.json"
    path.write_text(json.dumps({"env": {"OPENAI_API_KEY": "sk-file"}}), encoding="utf-8")
    assert loader._read_json_overrides(path) == {"llm": {"api_key": "sk-file"}}


def test_tool_output_max_bytes_rejects_sub_notice_values() -> None:
    with pytest.raises(ValidationError):
        ContextSettings(STRIX_TOOL_OUTPUT_MAX_BYTES=64)


def test_tool_output_max_bytes_accepts_floor() -> None:
    assert ContextSettings(STRIX_TOOL_OUTPUT_MAX_BYTES=1024).tool_output_max_bytes == 1024


# --------------------------------------------------------------------------- #
# _aliases_for
# --------------------------------------------------------------------------- #


def test_aliases_for_simple_alias() -> None:
    finfo = FieldInfo(alias="SIMPLE_ALIAS")
    assert loader._aliases_for(finfo) == ["SIMPLE_ALIAS"]


def test_aliases_for_alias_choices() -> None:
    finfo: FieldInfo = Field(  # type: ignore[assignment]
        default=None,
        validation_alias=AliasChoices("FIRST", "SECOND"),
    )
    assert loader._aliases_for(finfo) == ["FIRST", "SECOND"]


def test_aliases_for_string_validation_alias() -> None:
    finfo: FieldInfo = Field(default=None, validation_alias="STR_ALIAS")  # type: ignore[assignment]
    assert loader._aliases_for(finfo) == ["STR_ALIAS"]


def test_aliases_for_no_alias() -> None:
    assert loader._aliases_for(FieldInfo()) == []


# --------------------------------------------------------------------------- #
# apply_config_override + load_settings round-trip
# --------------------------------------------------------------------------- #


def test_apply_override_and_load_settings_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "cli-config.json"
    path.write_text(
        json.dumps({"env": {"STRIX_LLM": "round-trip-model", "PERPLEXITY_API_KEY": "pk"}}),
        encoding="utf-8",
    )

    loader.apply_config_override(path)
    settings = loader.load_settings()

    assert settings.llm.model == "round-trip-model"
    assert settings.integrations.perplexity_api_key == "pk"
    # Second call is memoized -> same object.
    assert loader.load_settings() is settings


def test_apply_config_override_invalidates_cache(tmp_path: Path) -> None:
    first = tmp_path / "first.json"
    first.write_text(json.dumps({"env": {"STRIX_LLM": "first-model"}}), encoding="utf-8")
    second = tmp_path / "second.json"
    second.write_text(json.dumps({"env": {"STRIX_LLM": "second-model"}}), encoding="utf-8")

    loader.apply_config_override(first)
    assert loader.load_settings().llm.model == "first-model"

    loader.apply_config_override(second)
    assert loader.load_settings().llm.model == "second-model"


# --------------------------------------------------------------------------- #
# persist_current
# --------------------------------------------------------------------------- #


def _save_opt_out(target: Path, ready: Event, saved: Event) -> None:
    os.environ["STRIX_TELEMETRY"] = "0"
    os.environ.pop("STRIX_RUN_RECORD_TIMINGS", None)
    loader.apply_config_override(target)
    loader.load_settings()
    ready.set()
    loader.persist_current()
    saved.set()


def test_concurrent_save_preserves_telemetry_opt_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "config.json"
    target.write_text('{"env": {}}', encoding="utf-8")
    loader.apply_config_override(target)
    monkeypatch.delenv("TELEMETRY", raising=False)
    monkeypatch.setenv("STRIX_RUN_RECORD_TIMINGS", "1")
    context = multiprocessing.get_context("spawn")
    ready, saved = context.Event(), context.Event()
    writer = context.Process(target=_save_opt_out, args=(target, ready, saved))

    def overlap(path: Path, text: str) -> None:
        # The first writer has already read the old preferences. Without
        # serialization the opt-out can finish before this stale write.
        writer.start()
        assert ready.wait(15)
        saved.wait(1)
        write_secret_text(path, text)

    monkeypatch.setattr(loader, "write_secret_text", overlap)
    try:
        loader.persist_current()
        writer.join(15)
        assert writer.exitcode == 0
    finally:
        if writer.is_alive():
            writer.terminate()
            writer.join(5)

    loader.apply_config_override(target)
    assert loader.load_settings().telemetry.enabled is False
    assert json.loads(target.read_text(encoding="utf-8"))["env"]["STRIX_RUN_RECORD_TIMINGS"] == "1"


def test_saved_opt_out_applies_to_a_running_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "config.json"
    loader.apply_config_override(target)
    monkeypatch.delenv("TELEMETRY", raising=False)
    cached = loader.load_settings()
    assert loader.telemetry_still_enabled()

    target.write_text('{"env": {"STRIX_TELEMETRY": "0"}}', encoding="utf-8")
    assert not loader.telemetry_still_enabled()
    assert loader.load_settings() is cached

    monkeypatch.setenv("STRIX_TELEMETRY", "1")
    assert loader.telemetry_still_enabled()


def test_a_later_opt_in_does_not_enable_a_disabled_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "config.json"
    loader.apply_config_override(target)
    monkeypatch.delenv("TELEMETRY", raising=False)
    target.write_text('{"env": {"STRIX_TELEMETRY": "0"}}', encoding="utf-8")
    assert not loader.telemetry_still_enabled()

    target.write_text('{"env": {"STRIX_TELEMETRY": "1"}}', encoding="utf-8")
    assert not loader.telemetry_still_enabled()


@pytest.mark.parametrize("content", ["{", "[]", '{"env": null}', None])
def test_skip_telemetry_if_the_preference_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str | None
) -> None:
    target = tmp_path / "config.json"
    loader.apply_config_override(target)
    monkeypatch.delenv("TELEMETRY", raising=False)
    assert loader.telemetry_still_enabled()

    if content is None:
        target.mkdir()  # Reading a directory as a settings file raises OSError.
    else:
        target.write_text(content, encoding="utf-8")
    assert not loader.telemetry_still_enabled()


def test_persist_current_writes_env_block(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_LLM", "persisted-model")
    target = tmp_path / "sub" / "cli-config.json"
    loader.apply_config_override(target)

    loader.persist_current()

    assert target.exists()
    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"STRIX_LLM": "persisted-model"}
    }


def test_persist_current_keeps_file_values_when_env_is_unset(tmp_path: Path) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"STRIX_LLM": "file-model", "LLM_API_KEY": "file-key"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    assert loader.load_settings().llm.model == "file-model"

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"STRIX_LLM": "file-model", "LLM_API_KEY": "file-key"}
    }


def test_persist_current_env_overrides_file_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"STRIX_LLM": "file-model", "PERPLEXITY_API_KEY": "file-pplx"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("PERPLEXITY_API_KEY", "env-pplx")

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"STRIX_LLM": "file-model", "PERPLEXITY_API_KEY": "env-pplx"}
    }


def test_linked_llm_model_change_drops_stored_key_and_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps(
            {
                "env": {
                    "STRIX_LLM": "file-model",
                    "STRIX_EFFORT_LLMS": "low,high",
                    "STRIX_MODEL_CONNECTIONS": {
                        "low": {"api_key": "low-key", "api_base": "https://low.example/v1"},
                    },
                    "LLM_API_KEY": "file-key",
                    "LLM_API_BASE": "http://file-base",
                    "PERPLEXITY_API_KEY": "pplx",
                }
            }
        ),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("STRIX_LLM", "env-model")

    llm = loader.load_settings().llm
    assert llm.model == "env-model"
    assert llm.api_key is None
    assert llm.api_base is None
    assert llm.effort_models == []
    assert llm.model_connections == {}

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"STRIX_LLM": "env-model", "PERPLEXITY_API_KEY": "pplx"}
    }


def test_effort_models_change_keeps_the_stored_llm_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"STRIX_LLM": "file-model", "LLM_API_KEY": "file-key"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("STRIX_EFFORT_LLMS", "env-low,env-high")

    llm = loader.load_settings().llm
    assert (llm.model, llm.api_key, llm.effort_models) == (
        "file-model",
        "file-key",
        ["env-low", "env-high"],
    )

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {
            "STRIX_LLM": "file-model",
            "LLM_API_KEY": "file-key",
            "STRIX_EFFORT_LLMS": "env-low,env-high",
        }
    }


def test_linked_llm_key_change_drops_stored_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"STRIX_LLM": "file-model", "LLM_API_KEY": "file-key"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("LLM_API_KEY", "new-key")

    assert loader.load_settings().llm.model is None

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {"env": {"LLM_API_KEY": "new-key"}}


def test_linked_llm_secondary_alias_in_env_is_not_a_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"STRIX_LLM": "file-model", "LLM_API_KEY": "file-key"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("LLM_API_KEY", "file-key")
    monkeypatch.setenv("OPENAI_API_KEY", "unrelated-global-key")

    llm = loader.load_settings().llm
    assert llm.model == "file-model"
    assert llm.api_key == "file-key"

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"STRIX_LLM": "file-model", "LLM_API_KEY": "file-key"}
    }


def test_linked_llm_unchanged_env_keeps_stored_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"STRIX_LLM": "file-model", "LLM_API_KEY": "file-key"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("STRIX_LLM", "file-model")

    assert loader.load_settings().llm.api_key == "file-key"

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {
        "env": {"STRIX_LLM": "file-model", "LLM_API_KEY": "file-key"}
    }


def test_persist_current_env_alias_replaces_other_alias_in_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(json.dumps({"env": {"OPENAI_API_KEY": "old-key"}}), encoding="utf-8")
    loader.apply_config_override(target)
    monkeypatch.setenv("LLM_API_KEY", "new-key")

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {"env": {"LLM_API_KEY": "new-key"}}


def test_persist_current_empty_env_clears_file_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"STRIX_LLM": "file-model", "PERPLEXITY_API_KEY": "pplx"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(target)
    monkeypatch.setenv("PERPLEXITY_API_KEY", "")

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {"env": {"STRIX_LLM": "file-model"}}


def test_persist_current_empty_primary_alias_does_not_save_sibling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(json.dumps({"env": {"PERPLEXITY_API_KEY": "pplx"}}), encoding="utf-8")
    loader.apply_config_override(target)
    monkeypatch.setenv("LLM_API_KEY", "")
    monkeypatch.setenv("OPENAI_API_KEY", "sibling-key")

    assert loader.load_settings().llm.api_key == ""

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {"env": {"PERPLEXITY_API_KEY": "pplx"}}


def test_persist_current_replaces_corrupt_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text("{not json", encoding="utf-8")
    loader.apply_config_override(target)
    monkeypatch.setenv("STRIX_LLM", "env-model")

    loader.persist_current()

    assert json.loads(target.read_text(encoding="utf-8")) == {"env": {"STRIX_LLM": "env-model"}}


@pytest.mark.parametrize(
    ("env_var", "section", "field"),
    [
        ("LLM_EXTRA_HEADERS", "llm", "extra_headers"),
        ("LLM_EXTRA_BODY", "llm", "extra_body"),
        ("DEDUPE_LLM_EXTRA_HEADERS", "dedupe", "extra_headers"),
        ("DEDUPE_LLM_EXTRA_BODY", "dedupe", "extra_body"),
    ],
)
def test_persisted_json_object_setting_reloads_without_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, env_var: str, section: str, field: str
) -> None:
    loader.apply_config_override(tmp_path / "cli-config.json")
    monkeypatch.setenv(env_var, '{"X-Tenant": "acme"}')
    loader.load_settings()
    loader.persist_current()
    monkeypatch.delenv(env_var)
    loader.apply_config_override(tmp_path / "cli-config.json")

    settings = loader.load_settings()

    assert getattr(getattr(settings, section), field) == {"X-Tenant": "acme"}


def test_json_object_setting_saved_as_object_still_loads(tmp_path: Path) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(
        json.dumps({"env": {"LLM_EXTRA_BODY": {"service_tier": "flex"}}}), encoding="utf-8"
    )
    loader.apply_config_override(target)

    assert loader.load_settings().llm.extra_body == {"service_tier": "flex"}


def test_invalid_saved_json_object_setting_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(json.dumps({"env": {"LLM_EXTRA_BODY": "not json"}}), encoding="utf-8")
    loader.apply_config_override(target)

    with pytest.raises(ValidationError):
        loader.load_settings()


def test_saved_string_setting_is_not_json_decoded(tmp_path: Path) -> None:
    target = tmp_path / "cli-config.json"
    target.write_text(json.dumps({"env": {"STRIX_LLM": '{"not": "decoded"}'}}), encoding="utf-8")
    loader.apply_config_override(target)

    assert loader.load_settings().llm.model == '{"not": "decoded"}'


def test_persist_current_sets_0600_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_LLM", "persisted-model")
    target = tmp_path / "cli-config.json"
    loader.apply_config_override(target)

    loader.persist_current()

    assert target.stat().st_mode & 0o777 == 0o600
