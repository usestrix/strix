"""Settings loader, override switch, and disk persistence."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from types import UnionType
from typing import TYPE_CHECKING, Any, Union, get_args, get_origin

from filelock import FileLock
from pydantic import AliasChoices, BaseModel

from strix.config.settings import LlmSettings, Settings, TelemetrySettings
from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from collections.abc import Mapping

    from pydantic.fields import FieldInfo


logger = logging.getLogger(__name__)


_DEFAULT_PATH: Path = Path.home() / ".strix" / "cli-config.json"
_override: Path | None = None
_cached: Settings | None = None

# Model, API key, and API base describe one provider connection. When the shell
# changes any of them, the stored values of the others no longer belong together
# and are dropped rather than mixed with the new value.
_LINKED_LLM_FIELDS = ("model", "api_key", "api_base")


def load_settings() -> Settings:
    """Resolve settings from env + JSON file + defaults. Memoized.

    Precedence: env vars win, then the JSON file, then field defaults.
    """
    global _cached  # noqa: PLW0603
    if _cached is None:
        source_path = _override or _DEFAULT_PATH
        init_kwargs: dict[str, Any] = _read_json_overrides(source_path)
        _cached = Settings(**init_kwargs)
        logger.debug(
            "load_settings: resolved (override=%s, file_used=%s, json_keys=%d)",
            _override is not None,
            source_path.exists(),
            sum(len(v) for v in init_kwargs.values()),
        )
    return _cached


def apply_config_override(path: Path) -> None:
    """Switch the JSON source to ``path`` and invalidate the cache."""
    global _override, _cached  # noqa: PLW0603
    _override = path
    _cached = None
    logger.info("config override applied: %s", path)


def telemetry_still_enabled() -> bool:
    """Honor a later opt-out without replacing the running process's settings."""
    try:
        if not load_settings().telemetry.enabled:
            return False
        # Another process can save an opt-out after settings were cached. Use the
        # same file and environment precedence without enabling a disabled session.
        overrides = _read_json_overrides(_override or _DEFAULT_PATH, strict=True)
        return TelemetrySettings(**overrides.get("telemetry", {})).enabled
    except (OSError, ValueError):
        return False


def persist_current() -> None:
    """Merge currently-set env vars into the active config file (0o600).

    Values already in the file survive when their env var is unset, so a
    run that gets its settings from the file does not erase them. An env
    var set to the empty string clears the field from the file. A change to
    any linked LLM connection var drops the whole stored connection first.
    """
    s = load_settings()
    target = _override or _DEFAULT_PATH
    target.parent.mkdir(parents=True, exist_ok=True)

    # Lock a stable sibling because the settings file is atomically replaced.
    # Hold it through the entire merge so a stale save cannot undo an opt-out.
    with FileLock(target.with_name(f".{target.name}.lock"), mode=0o600, timeout=10):
        _merge_and_write(target, s)


def _merge_and_write(target: Path, settings: Settings) -> None:
    env_block = _drop_stale_llm_connection(_read_env_block(target))
    for sub_name in type(settings).model_fields:
        sub_model = getattr(settings, sub_name)
        if not isinstance(sub_model, BaseModel):
            continue
        for finfo in type(sub_model).model_fields.values():
            aliases = [alias.upper() for alias in _aliases_for(finfo)]
            active = next((alias for alias in aliases if alias in os.environ), None)
            if active is None:
                continue
            for alias in aliases:
                env_block.pop(alias, None)
            if os.environ[active]:
                env_block[active] = os.environ[active]

    write_secret_text(target, json.dumps({"env": env_block}, indent=2))


def _aliases_for(finfo: FieldInfo) -> list[str]:
    """Collect every env-var name that should populate ``finfo``."""
    aliases: list[str] = []
    if finfo.alias:
        aliases.append(finfo.alias)
    va = finfo.validation_alias
    if isinstance(va, AliasChoices):
        aliases.extend(c for c in va.choices if isinstance(c, str))
    elif isinstance(va, str):
        aliases.append(va)
    return aliases


def _read_json_overrides(path: Path, *, strict: bool = False) -> dict[str, dict[str, Any]]:
    """Read ``{"env": {...}}`` from ``path`` and remap to nested kwargs.

    Only includes keys whose env var is NOT already set, so env always
    wins over the persisted file.
    """
    env_block_upper = _drop_stale_llm_connection(_read_env_block(path, strict=strict))
    if not env_block_upper:
        return {}
    env_present = {k.upper() for k in os.environ}

    nested: dict[str, dict[str, Any]] = {}
    for sub_name, sub_finfo in Settings.model_fields.items():
        sub_cls = sub_finfo.annotation
        if not (isinstance(sub_cls, type) and issubclass(sub_cls, BaseModel)):
            continue
        sub_data: dict[str, Any] = {}
        for fname, finfo in sub_cls.model_fields.items():
            aliases = [alias.upper() for alias in _aliases_for(finfo)]
            if any(alias in env_present for alias in aliases):
                continue  # env wins under some alias; skip the JSON file for this field
            for alias in aliases:
                if alias in env_block_upper:
                    sub_data[fname] = _decode_saved_value(finfo, env_block_upper[alias])
                    break
        if sub_data:
            nested[sub_name] = sub_data
    return nested


def _decode_saved_value(finfo: FieldInfo, value: Any) -> Any:
    """Decode a JSON string saved for a dict field, as pydantic does for env vars.

    ``persist_current`` saves env values verbatim, so a dict setting such as
    ``LLM_EXTRA_HEADERS`` lands in the file as JSON text. Values that are
    already objects, or aren't valid JSON, are left for validation to judge.
    """
    if not isinstance(value, str) or not _is_dict_field(finfo):
        return value
    try:
        return json.loads(value)
    except ValueError:
        return value


def _is_dict_field(finfo: FieldInfo) -> bool:
    annotation = finfo.annotation
    candidates = (
        get_args(annotation) if get_origin(annotation) in (Union, UnionType) else (annotation,)
    )
    return any(c is dict or get_origin(c) is dict for c in candidates)


def _first_alias_value(aliases: list[str], source: Mapping[str, Any]) -> Any | None:
    return next((source[alias] for alias in aliases if alias in source), None)


def _drop_stale_llm_connection(env_block: dict[str, Any]) -> dict[str, Any]:
    """Remove every linked LLM var from ``env_block`` if the shell changed any of them."""
    linked_aliases = [
        [alias.upper() for alias in _aliases_for(LlmSettings.model_fields[name])]
        for name in _LINKED_LLM_FIELDS
    ]
    changed = any(
        (env_value := _first_alias_value(aliases, os.environ)) is not None
        and env_value != _first_alias_value(aliases, env_block)
        for aliases in linked_aliases
    )
    if not changed:
        return env_block
    stale = {alias for aliases in linked_aliases for alias in aliases}
    # The saved effort models belonged to the old connection; the reverse does not hold.
    stale.update(a.upper() for a in _aliases_for(LlmSettings.model_fields["effort_models"]))
    stale.update(a.upper() for a in _aliases_for(LlmSettings.model_fields["model_connections"]))
    return {k: v for k, v in env_block.items() if k not in stale}


def _read_env_block(path: Path, *, strict: bool = False) -> dict[str, Any]:
    """Read saved preferences, distinguishing invalid data from defaults for telemetry."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (json.JSONDecodeError, OSError):
        if strict:
            raise
        return {}
    env_block = data.get("env", {}) if isinstance(data, dict) else None
    if not isinstance(env_block, dict):
        if strict:
            raise ValueError("Invalid settings file: expected an object with an env mapping")
        return {}
    return {str(k).upper(): v for k, v in env_block.items()}
