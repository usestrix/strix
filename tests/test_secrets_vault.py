"""Stored credentials reach tools as values and the model only as placeholders."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import shlex
from html import escape
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import quote

import pytest
from agents import ModelSettings, ModelTracing
from agents.items import ModelResponse
from agents.models.interface import Model
from agents.tool import FunctionTool
from agents.usage import Usage

from strix.agents import factory
from strix.config.models import _TurnGuardModel
from strix.core.secrets_vault import (
    SecretVault,
    UnknownPlaceholderError,
    get_vault,
    register_secret_specs,
)
from strix.report import sarif, writer
from strix.telemetry import logging as strix_logging


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Iterator
    from pathlib import Path

# Fake test-only credentials.
_PASSWORD = "S3cr3t pa$$ w'rd"  # noqa: S105
_TOKEN = "tok-9f8e7d6c5b4a"  # noqa: S105


@pytest.fixture
def vault() -> Iterator[SecretVault]:
    shared = get_vault()
    shared.clear()
    shared.register("alice.password", _PASSWORD, username="alice")
    shared.register("api.token", _TOKEN)
    yield shared
    shared.clear()


def _encoded_forms() -> list[str]:
    return [
        _PASSWORD,
        quote(_PASSWORD, safe=""),
        json.dumps(_PASSWORD)[1:-1],
        escape(_PASSWORD),
        base64.b64encode(_PASSWORD.encode()).decode(),
        base64.b64encode(f"alice:{_PASSWORD}".encode()).decode(),
        _TOKEN,
    ]


# -- vault ----------------------------------------------------------------------------


def test_raw_value_masks_back_to_its_placeholder(vault: SecretVault) -> None:
    assert vault.mask(f"pw={_PASSWORD}; t={_TOKEN}") == (
        "pw={{secret:alice.password}}; t={{secret:api.token}}"
    )


@pytest.mark.parametrize("form", [f for f in _encoded_forms()[1:6] if f != _PASSWORD])
def test_encoded_value_masks_to_a_marker_that_is_not_a_placeholder(
    vault: SecretVault, form: str
) -> None:
    masked = vault.mask(f"x {form} y")

    assert masked == "x [masked:alice.password] y"
    assert vault.substitute(masked) == masked


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "sha256", "sha512"])
def test_unsalted_digest_of_a_secret_is_masked(vault: SecretVault, algorithm: str) -> None:
    digest = hashlib.new(algorithm, _PASSWORD.encode()).hexdigest()

    assert vault.mask(f'{{"password":"{digest}"}}') == '{"password":"[masked:alice.password]"}'
    assert vault.mask(digest.upper()) == "[masked:alice.password]"


def test_json_escaped_value_is_masked() -> None:
    vault = SecretVault()
    vault.register("q.password", 'ab"cd\\ef')

    assert vault.mask('{"pw": "ab\\"cd\\\\ef"}') == '{"pw": "[masked:q.password]"}'


def test_substitute_fills_known_and_rejects_unknown_placeholders(vault: SecretVault) -> None:
    assert vault.substitute("Bearer {{secret:api.token}}") == f"Bearer {_TOKEN}"
    # Template-injection probes look alike but are not placeholders.
    assert vault.substitute("{{7*191}} {{config}}") == "{{7*191}} {{config}}"
    with pytest.raises(UnknownPlaceholderError, match=r"Available: .*secret:api\.token"):
        vault.substitute("{{secret:bob.password}}")


def test_short_value_is_usable_but_not_masked(caplog: pytest.LogCaptureFixture) -> None:
    vault = SecretVault()
    with caplog.at_level(logging.WARNING):
        assert vault.register("pin", "1234") is False

    assert vault.substitute("{{secret:pin}}") == "1234"
    assert vault.mask("order 1234") == "order 1234"
    assert "1234" not in caplog.text


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("login -p {{secret:alice.password}}", "login -p 'S3cr3t pa$$ w'\"'\"'rd'"),
        ('curl -H "X-Key: {{secret:api.token}}" u', f'curl -H "X-Key: {_TOKEN}" u'),
        ("echo '{{secret:api.token}}'", f"echo '{_TOKEN}'"),
        ('curl -H "Authorization: "{{secret:api.token}}', f'curl -H "Authorization: "{_TOKEN}'),
    ],
)
def test_shell_substitution_keeps_the_value_one_literal_word(
    vault: SecretVault, command: str, expected: str
) -> None:
    assert vault.substitute_shell(command) == expected


@pytest.mark.parametrize(
    "command", ['echo "{{secret:alice.password}}"', "echo '{{secret:alice.password}}'"]
)
def test_shell_substitution_refuses_a_value_that_would_break_its_quotes(
    vault: SecretVault, command: str
) -> None:
    with pytest.raises(UnknownPlaceholderError, match="outside any quotes"):
        vault.substitute_shell(command)


def test_secret_specs_read_env_and_files_never_literals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = SecretVault()
    monkeypatch.setenv("STRIX_TEST_SECRET", "from-env-123")
    secret_file = tmp_path / "key.txt"
    secret_file.write_text("from-file-456\n", encoding="utf-8")

    specs = register_secret_specs(["a=env:STRIX_TEST_SECRET", f"b=file:{secret_file}"], vault)

    assert specs == ["a=env:STRIX_TEST_SECRET", f"b=file:{secret_file}"]
    assert vault.substitute("{{secret:a}} {{secret:b}}") == "from-env-123 from-file-456"
    with pytest.raises(ValueError, match="NAME=env:VARIABLE") as error:
        register_secret_specs(["c=plaintext-value-789"], vault)
    assert "plaintext-value-789" not in str(error.value)


# -- the model boundary ---------------------------------------------------------------


class _Capture(Model):
    def __init__(self) -> None:
        self.seen: list[Any] = []

    async def get_response(self, system_instructions: Any, input: Any, *_: Any, **__: Any) -> Any:  # noqa: A002
        self.seen.append((system_instructions, input))
        return ModelResponse(output=[], usage=Usage(), response_id=None)

    async def stream_response(  # type: ignore[override]
        self,
        system_instructions: Any,
        input: Any,  # noqa: A002
        *_: Any,
        **__: Any,
    ) -> AsyncIterator[Any]:
        self.seen.append((system_instructions, input))
        for event in ():
            yield event


def _leaky_input() -> list[Any]:
    forms = " | ".join(_encoded_forms())
    return [
        {"role": "user", "content": f"log in with {_PASSWORD}"},
        {
            "type": "function_call",
            "call_id": "c1",
            "name": "exec_command",
            "arguments": json.dumps({"cmd": f"curl -u alice:{_PASSWORD} https://t"}),
        },
        {"type": "function_call_output", "call_id": "c1", "output": f"echoed: {forms}"},
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("streamed", [False, True])
async def test_no_stored_value_reaches_the_model_in_any_form(
    vault: SecretVault, streamed: bool
) -> None:
    inner = _Capture()
    guarded = _TurnGuardModel(inner)
    call: tuple[Any, ...] = (
        f"system: token {_TOKEN}",
        _leaky_input(),
        ModelSettings(),
        [],
        None,
        [],
        ModelTracing.DISABLED,
    )
    kwargs: dict[str, Any] = {"previous_response_id": None, "conversation_id": None, "prompt": None}
    if streamed:
        async for _ in guarded.stream_response(*call, **kwargs):
            pass
    else:
        await guarded.get_response(*call, **kwargs)

    sent = json.dumps(inner.seen, default=str)
    for form in _encoded_forms():
        assert form not in sent
        assert json.dumps(form)[1:-1] not in sent
    assert "{{secret:alice.password}}" in sent
    assert vault.hits["model_request"] > 0


# -- tools ----------------------------------------------------------------------------


def _capturing_tool(name: str, captured: dict[str, str], output: str = "ok") -> FunctionTool:
    async def invoke(_ctx: Any, raw_input: str) -> str:
        captured["raw_input"] = raw_input
        return output

    return FunctionTool(
        name=name,
        description="test tool",
        params_json_schema={"type": "object", "properties": {}},
        on_invoke_tool=invoke,
    )


@pytest.mark.usefixtures("vault")
@pytest.mark.asyncio
async def test_exec_command_sends_values_and_returns_placeholders() -> None:
    captured: dict[str, str] = {}
    tool = _capturing_tool("exec_command", captured, output=f"server said {_TOKEN}")
    wrapped = factory._wrap_exec_command(tool)

    result = await wrapped.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "curl -H 'X-Key: {{secret:api.token}}' t"})
    )

    assert _TOKEN in json.loads(captured["raw_input"])["cmd"]
    assert result == "server said {{secret:api.token}}"


@pytest.mark.usefixtures("vault")
@pytest.mark.asyncio
@pytest.mark.parametrize("password", ["a b;touch /tmp/pwned", "x$(id)`id`", 'it\'s \\ "q"'])
async def test_tagged_command_runs_the_value_as_one_literal_argument(
    vault: SecretVault, password: str
) -> None:
    vault.register("evil.password", password)
    captured: dict[str, str] = {}
    wrapped = factory._wrap_exec_command(_capturing_tool("exec_command", captured))
    ctx = SimpleNamespace(context={"agent_id": "agent-1"})

    await wrapped.on_invoke_tool(
        cast("Any", ctx), json.dumps({"cmd": "printf %s {{secret:evil.password}}"})
    )

    sent = json.loads(captured["raw_input"])["cmd"]
    assert sent.startswith("exec env")
    # Unwrap both shell layers exactly as bash would: the value stays one word.
    inner = shlex.split(sent)[-1]
    assert shlex.split(inner) == ["printf", "%s", password]


@pytest.mark.parametrize(
    "command",
    [
        "echo \\{{secret:api.token}}",
        "cat <<EOF\n{{secret:api.token}}\nEOF",
        "echo $'{{secret:api.token}}'",
        "echo `echo {{secret:api.token}}`",
    ],
)
def test_shell_substitution_refuses_quoting_it_cannot_follow(
    vault: SecretVault, command: str
) -> None:
    with pytest.raises(UnknownPlaceholderError, match="plain argument"):
        vault.substitute_shell(command)


def test_inline_images_are_not_scanned(vault: SecretVault) -> None:
    image = "data:image/png;base64," + base64.b64encode(_TOKEN.encode()).decode()

    assert vault.mask(image) == image


@pytest.mark.usefixtures("vault")
@pytest.mark.asyncio
async def test_exec_command_with_unknown_placeholder_is_not_run() -> None:
    captured: dict[str, str] = {}
    wrapped = factory._wrap_exec_command(_capturing_tool("exec_command", captured))

    result = await wrapped.on_invoke_tool(
        cast("Any", None), json.dumps({"cmd": "echo {{secret:nope}}"})
    )

    assert captured == {}
    assert "not executed" in result
    assert "{{secret:api.token}}" in result


@pytest.mark.usefixtures("vault")
@pytest.mark.asyncio
async def test_write_stdin_types_the_raw_value() -> None:
    captured: dict[str, str] = {}
    wrapped = factory._wrap_write_stdin(_capturing_tool("write_stdin", captured))

    await wrapped.on_invoke_tool(
        cast("Any", None),
        json.dumps({"session_id": 1, "chars": "{{secret:alice.password}}\\n"}),
    )

    assert json.loads(captured["raw_input"])["chars"] == f"{_PASSWORD}\n"


@pytest.mark.usefixtures("vault")
@pytest.mark.asyncio
async def test_bounded_tool_results_are_masked() -> None:
    captured: dict[str, str] = {}
    tool = factory._with_bounded_result(
        _capturing_tool("view_request", captured, output=f"Authorization: Bearer {_TOKEN}")
    )

    result = await tool.on_invoke_tool(cast("Any", None), "{}")

    assert result == "Authorization: Bearer {{secret:api.token}}"


def test_replayed_request_substitutes_url_headers_and_body(vault: SecretVault) -> None:
    url, headers, body = vault.substitute_request(
        "https://t/api?k={{secret:api.token}}",
        {"Authorization": "Bearer {{secret:api.token}}"},
        '{"password": "{{secret:alice.password}}"}',
    )

    assert url == f"https://t/api?k={_TOKEN}"
    assert headers == {"Authorization": f"Bearer {_TOKEN}"}
    assert body == f'{{"password": "{_PASSWORD}"}}'


# -- what lands on disk ---------------------------------------------------------------


@pytest.mark.usefixtures("vault")
def test_report_files_and_sarif_are_masked(tmp_path: Path) -> None:
    writer.write_run_record(tmp_path, {"instruction": f"use {_PASSWORD}"})
    writer.write_executive_report(tmp_path, f"found token {_TOKEN}")
    sarif.write_sarif_report(
        tmp_path / "findings.sarif",
        [{"id": "v1", "title": "Leak", "severity": "high", "description": f"key {_TOKEN}"}],
    )

    on_disk = "".join(
        path.read_text(encoding="utf-8") for path in tmp_path.rglob("*") if path.is_file()
    )
    for form in _encoded_forms():
        assert form not in on_disk
    assert "{{secret:api.token}}" in on_disk


@pytest.mark.usefixtures("vault")
def test_log_lines_are_masked() -> None:
    formatter = strix_logging._MaskingFormatter("%(message)s")
    record = logging.LogRecord("strix.t", logging.INFO, __file__, 1, "sent %s", (_TOKEN,), None)

    assert formatter.format(record) == "sent {{secret:api.token}}"


def test_a_leak_left_in_the_history_is_counted_once() -> None:
    vault = SecretVault()
    vault.register("login", "correct-horse-battery")
    history = [{"role": "user", "content": "the password is correct-horse-battery"}]

    for _ in range(50):
        masked = vault.mask_data(history, count_as="model_request")

    assert "correct-horse-battery" not in str(masked)
    assert vault.hits["model_request"] == 1

    vault.mask_data([{"content": "again: correct-horse-battery"}], count_as="model_request")
    assert vault.hits["model_request"] == 2
