"""Try a model connection in a process of its own, see ``connection``.

Loading the model libraries takes far longer than the question itself, so one
process is started ahead and waits. It gets the connection only when it is used,
answers once and ends: no two connections ever share a process.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from strix.config import apply_config_override, load_settings
from strix.config.loader import config_override, reload_settings
from strix.interface.main import warm_up_llm
from strix.interface.web.bedrock_models import list_bedrock_models
from strix.interface.web.connection import is_credential, without_credentials


if TYPE_CHECKING:
    from collections.abc import Mapping

CHECK_FLAG = "--check-model"
_TIMEOUT = 180.0
_MAX_ERROR = 1500
_MAX_ANSWER = 200
# Imported by the first request otherwise.
_SLOW_IMPORTS = ("strix.report.dedupe", "agents.extensions.models.litellm_model")


def _command() -> list[str]:
    if getattr(sys, "frozen", False):
        command = [sys.executable, "gui", CHECK_FLAG]
    else:
        # -P: never import from the working directory, which may be the code under test.
        command = [sys.executable, "-P", "-m", "strix.interface.web.model_check"]
    config = config_override()
    return [*command, str(config)] if config else command


class ModelChecker:
    """Runs each request in a fresh process and keeps the next one ready."""

    def __init__(self, startup: Mapping[str, str]) -> None:
        self._environment = without_credentials(startup)
        self._spare: subprocess.Popen[bytes] | None = None

    def warm(self) -> None:
        if self._spare is None or self._spare.poll() is not None:
            self._spare = subprocess.Popen(  # noqa: S603
                _command(),
                env=self._environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )

    def close(self) -> None:
        """Let the waiting process end by itself, without waiting for it.

        Killing the packaged binary would only hit its launcher.
        """
        spare, self._spare = self._spare, None
        if spare is not None:
            threading.Thread(target=spare.communicate, daemon=True).start()

    async def ask(self, environment: Mapping[str, str]) -> dict[str, Any]:
        """``answer`` and ``seconds``, or ``error`` with the reason."""
        return await self._run("ask", environment)

    async def bedrock_models(self, environment: Mapping[str, str]) -> dict[str, Any]:
        """``models`` and ``aws_region``, or ``error`` with the reason."""
        return await self._run("bedrock_models", environment)

    async def _run(self, task: str, environment: Mapping[str, str]) -> dict[str, Any]:
        self.warm()
        process, self._spare = cast("subprocess.Popen[bytes]", self._spare), None
        request = json.dumps({"task": task, "environment": dict(environment)}).encode()
        try:
            # In a thread, because the event loop strix uses on Windows cannot run processes.
            output, _ = await asyncio.to_thread(process.communicate, request, timeout=_TIMEOUT)
        except subprocess.TimeoutExpired:
            return {"error": f"The model check did not finish within {_TIMEOUT:.0f} seconds"}
        finally:
            if process.poll() is None:
                process.kill()
        try:
            return cast("dict[str, Any]", dict(json.loads(output)))
        except (ValueError, TypeError):
            code = process.returncode
            return {"error": f"The model check ended without a result (exit code {code})"}


def _without_secrets(text: str) -> str:
    """Providers like to quote the key they refused."""
    settings = load_settings()
    secrets = [settings.llm.api_key, settings.dedupe.api_key]
    secrets.extend(value for name, value in os.environ.items() if is_credential(name))
    for headers in (settings.llm.extra_headers, settings.dedupe.extra_headers):
        secrets.extend((headers or {}).values())
    for secret in sorted(
        {value for value in secrets if value and len(value) > 3}, key=len, reverse=True
    ):
        text = text.replace(secret, "[hidden]")
    return text


def _ask() -> dict[str, Any]:
    started = time.monotonic()
    try:
        answer = asyncio.run(warm_up_llm())
    except SystemExit:
        return {
            "error": f"'{load_settings().llm.model}' is not a known OpenAI model. "
            "Write other models as provider/model, for example anthropic/claude-opus-5-5."
        }
    except Exception as exc:  # noqa: BLE001 - the reason is the result
        return {"error": _without_secrets(str(exc) or type(exc).__name__)[:_MAX_ERROR]}
    return {
        "answer": _without_secrets(answer).strip()[:_MAX_ANSWER],
        "seconds": round(time.monotonic() - started, 1),
    }


def _handle(request: dict[str, Any], config: str | None) -> dict[str, Any]:
    os.environ.clear()
    os.environ.update(request["environment"])
    if config:
        apply_config_override(Path(config))
    else:
        reload_settings()
    if request["task"] == "bedrock_models":
        try:
            region, models = list_bedrock_models()
        except Exception as exc:  # noqa: BLE001 - the reason is the result
            return {"error": _without_secrets(str(exc))[:_MAX_ERROR]}
        return {"aws_region": region, "models": models}
    return _ask()


def main(argv: list[str]) -> int:
    # Libraries print; only the result may reach the real stdout.
    with Path(os.devnull).open("w", encoding="utf-8") as sink, contextlib.redirect_stdout(sink):
        for name in _SLOW_IMPORTS:
            importlib.import_module(name)
        request = sys.stdin.buffer.read()
        if not request:
            return 0  # The page was closed, or this process was never needed.
        try:
            result = _handle(json.loads(request), argv[0] if argv else None)
        except Exception as exc:  # noqa: BLE001 - invalid settings are a result as well
            result = {"error": f"Invalid settings: {type(exc).__name__}"}
    sys.stdout.write(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
