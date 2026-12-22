"""Try a model connection in a process of its own, see ``connection``."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.config import apply_config_override, load_settings
from strix.config.loader import config_override
from strix.interface.main import warm_up_llm


if TYPE_CHECKING:
    from collections.abc import Mapping

CHECK_FLAG = "--check-model"
_TIMEOUT = 180.0
_MAX_ERROR = 1500


def _command() -> list[str]:
    if getattr(sys, "frozen", False):
        command = [sys.executable, "gui", CHECK_FLAG]
    else:
        # -P: never import from the working directory, which may be the code under test.
        command = [sys.executable, "-P", "-m", "strix.interface.web.model_check"]
    config = config_override()
    return [*command, str(config)] if config else command


async def check_model(environment: Mapping[str, str]) -> str:
    """Return why the model does not answer, or an empty string when it does."""
    # Popen in a thread, because the event loop strix uses on Windows cannot run processes.
    process = subprocess.Popen(  # noqa: S603
        _command(),
        env=dict(environment),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        output, _ = await asyncio.to_thread(process.communicate, timeout=_TIMEOUT)
    except subprocess.TimeoutExpired:
        return f"The model check did not finish within {_TIMEOUT:.0f} seconds"
    finally:
        if process.poll() is None:
            process.kill()
    try:
        return str(json.loads(output)["error"])
    except (ValueError, KeyError, TypeError):
        return f"The model check ended without a result (exit code {process.returncode})"


def _without_secrets(text: str) -> str:
    """Providers like to quote the key they refused."""
    settings = load_settings()
    secrets = [settings.llm.api_key, settings.dedupe.api_key]
    for headers in (settings.llm.extra_headers, settings.dedupe.extra_headers):
        secrets.extend((headers or {}).values())
    for secret in sorted({value for value in secrets if value}, key=len, reverse=True):
        text = text.replace(secret, "[hidden]")
    return text


def _try_model() -> str:
    try:
        asyncio.run(warm_up_llm())
    except SystemExit:
        return (
            f"'{load_settings().llm.model}' is not a known OpenAI model. "
            "Write other models as provider/model, for example anthropic/claude-opus-5-5."
        )
    except Exception as exc:  # noqa: BLE001 - the reason is the result
        return _without_secrets(str(exc) or type(exc).__name__)[:_MAX_ERROR]
    return ""


def main(argv: list[str]) -> int:
    result: dict[str, Any] = {}
    # Libraries print; only the result may reach the real stdout.
    with Path(os.devnull).open("w", encoding="utf-8") as sink, contextlib.redirect_stdout(sink):
        try:
            if argv:
                apply_config_override(Path(argv[0]))
            result["error"] = _try_model()
        except Exception as exc:  # noqa: BLE001 - invalid settings are a result as well
            result["error"] = f"Invalid settings: {type(exc).__name__}"
    sys.stdout.write(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
