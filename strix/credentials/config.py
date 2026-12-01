"""1Password CLI binary resolution and settings validation."""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path
from typing import TYPE_CHECKING, Final

from strix.config import load_settings


if TYPE_CHECKING:
    from strix.config.settings import OnePasswordSettings


logger = logging.getLogger(__name__)

_COMMON_OP_PATHS: Final = (
    "/opt/homebrew/bin/op",
    "/usr/local/bin/op",
    "~/.local/bin/op",
)


class OnePasswordConfigError(RuntimeError):
    """1Password integration is enabled but misconfigured or missing ``op``."""


def _is_executable_file(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def resolve_op_binary(settings: OnePasswordSettings | None = None) -> Path:
    """Locate the ``op`` CLI binary.

    Order: ``STRIX_OP_BIN`` (if an executable file), ``op`` on ``PATH``,
    then common install locations (``/opt/homebrew/bin/op``, ``/usr/local/bin/op``,
    ``~/.local/bin/op``).
    """
    cfg = settings if settings is not None else load_settings().onepassword
    explicit = (cfg.binary or "").strip()
    if explicit:
        path = Path(explicit).expanduser()
        if _is_executable_file(path):
            return path
        raise OnePasswordConfigError(f"STRIX_OP_BIN={explicit!r} is not an executable file.")

    on_path = shutil.which("op")
    if on_path:
        return Path(on_path)

    for candidate in _COMMON_OP_PATHS:
        path = Path(candidate).expanduser()
        if _is_executable_file(path):
            return path

    raise OnePasswordConfigError(
        "Could not find the 1Password CLI ('op'). Install it "
        "(https://developer.1password.com/docs/cli/get-started/) "
        "or set STRIX_OP_BIN to its path."
    )


def validate_onepassword_settings(
    settings: OnePasswordSettings | None = None,
    *,
    check_binary: bool = True,
) -> Path | None:
    """Validate 1Password settings when enabled; return resolved ``op`` path or ``None``."""
    cfg = settings if settings is not None else load_settings().onepassword
    if not cfg.is_enabled:
        return None
    if not (cfg.service_account_token or "").strip():
        raise OnePasswordConfigError(
            "1Password integration is enabled (STRIX_OP_ENABLED), but "
            "OP_SERVICE_ACCOUNT_TOKEN is not set."
        )
    if not cfg.allowed_vaults:
        raise OnePasswordConfigError(
            "STRIX_OP_VAULTS is required when 1Password integration is enabled. "
            "Set it to a comma-separated allow-list of test vault names or IDs."
        )
    if not check_binary:
        return None
    return resolve_op_binary(cfg)
