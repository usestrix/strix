"""Stored credentials reach tools as values and the model only as placeholders."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import shlex
import subprocess
import sys
import time
from datetime import UTC, datetime
from html import escape, unescape
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import pytest
from agents import ModelSettings, ModelTracing
from agents.items import ModelResponse
from agents.models.interface import Model
from agents.tool import FunctionTool
from agents.usage import Usage

from strix.agents import factory
from strix.config.models import _TurnGuardModel
from strix.core.secrets_vault import (
    PLACEHOLDER_RE,
    SecretVault,
    UnknownPlaceholderError,
    get_vault,
    register_secret_specs,
)
from strix.report import sarif, writer
from strix.telemetry import logging as strix_logging
from strix.tools.proxy.backend import RequestInfo
from strix.tools.proxy.message import modified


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
        ("curl -u {{secret:alice.password}}", "curl -u 'S3cr3t pa$$ w'\"'\"'rd'"),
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
    "command", ['curl -u "{{secret:alice.password}}"', "curl -u '{{secret:alice.password}}'"]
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
        cast("Any", ctx), json.dumps({"cmd": "curl -u {{secret:evil.password}}"})
    )

    sent = json.loads(captured["raw_input"])["cmd"]
    assert sent.startswith("exec env")
    # Unwrap both shell layers exactly as bash would: the value stays one word.
    inner = shlex.split(sent)[-1]
    assert shlex.split(inner) == ["curl", "-u", password]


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


# -- forms a value comes back in ------------------------------------------------------


@pytest.mark.parametrize(
    "form",
    [
        quote("p/w!'(a)*b c", safe="!'()*"),
        quote("p/w!'(a)*b c", safe="").lower(),
        json.dumps("p/w!'(a)*b c").replace("/", "\\/")[1:-1],
        escape("p/w!'(a)*b c").replace("&#x27;", "&#39;"),
    ],
)
def test_other_encoders_forms_are_masked(form: str) -> None:
    vault = SecretVault()
    vault.register("x.password", "p/w!'(a)*b c")

    assert vault.mask(f"<{form}>") == "<[masked:x.password]>"


def test_json_inside_json_and_unescaped_umlauts_are_masked() -> None:
    vault = SecretVault()
    vault.register("x.password", 'grün"es-Haus')
    inner = json.dumps({"pw": 'grün"es-Haus'}, ensure_ascii=False)

    assert "Haus" not in vault.mask(inner)
    assert "Haus" not in vault.mask(json.dumps({"body": inner}, ensure_ascii=False))


@pytest.mark.parametrize("prefix", ["", "a", "ab", "user:", "client-id:"])
def test_a_secret_inside_a_longer_base64_text_is_masked(vault: SecretVault, prefix: str) -> None:
    text = base64.b64encode(f"{prefix}{_TOKEN}:tail".encode()).decode()

    masked = vault.mask(text)

    assert "[masked:api.token]" in masked
    kept = masked.split("[masked:api.token]")
    # At most one character on either side may still depend on the token.
    assert len(kept[0]) <= len(base64.b64encode(prefix.encode()).rstrip(b"=")) + 1
    assert len(kept[1].rstrip("=")) <= len(base64.b64encode(b":tail").rstrip(b"=")) + 1


@pytest.mark.parametrize(
    ("stored", "inner"),
    [
        ("Bearer abc123def456ghi", "abc123def456ghi"),
        ("Token abc123def456ghi", "abc123def456ghi"),
        ("Basic " + base64.b64encode(b"bob:Pw-of-bob-77").decode(), "Pw-of-bob-77"),
        ("theme=dark; sid=s9f8e7d6c5b4a3", "s9f8e7d6c5b4a3"),
    ],
)
def test_the_secret_part_of_a_header_value_is_masked_alone(stored: str, inner: str) -> None:
    vault = SecretVault()
    vault.register("alice.header", stored)

    assert vault.mask(f'{{"t":"{inner}"}}') == '{"t":"[masked:alice.header]"}'
    assert vault.mask(f"h: {stored}") == "h: {{secret:alice.header}}"


def test_plain_words_in_a_cookie_string_stay_readable() -> None:
    vault = SecretVault()
    vault.register("alice.cookie", "consent=accepted-all-cookies; lang=de; sid=s9f8e7d6c5b4a3")

    assert vault.mask("accepted-all-cookies in de") == "accepted-all-cookies in de"


def test_encoded_forms_of_an_inner_token_and_urlsafe_base64_are_masked() -> None:
    vault = SecretVault()
    vault.register("h", "Bearer abc+def/123456")
    vault.register("s", "ab??>>??>>-secret~~")

    assert vault.mask("t=abc%2Bdef%2F123456") == "t=[masked:h]"
    assert "[masked:s]" in vault.mask(
        base64.urlsafe_b64encode(b"ab??>>??>>-secret~~:tail").decode()
    )


def test_a_secret_stored_later_is_masked_in_a_text_already_seen() -> None:
    vault = SecretVault()
    vault.register("first", "first-secret-1")
    text = "body with second-secret-2"
    assert vault.mask(text) == text

    vault.register("second", "second-secret-2")

    assert vault.mask(text) == "body with {{secret:second}}"


def test_masking_a_long_history_with_many_secrets_is_fast() -> None:
    vault = SecretVault()
    for n in range(200):
        vault.register(f"s{n}", f"secret-value-{n:04d}-{hashlib.sha256(bytes([n])).hexdigest()}")
    history = [{"content": f"{n} " + "GET /api/orders HTTP/1.1 200 OK " * 300} for n in range(100)]

    started = time.monotonic()
    vault.mask_data(history)
    first = time.monotonic() - started
    started = time.monotonic()
    vault.mask_data(history)
    again = time.monotonic() - started

    assert first < 10
    assert again < first


# -- a value is encoded for its place in a request --------------------------------------

_HARD = "a&b=c\"d'<e>%41+f g/ü"


def _request(url: str = "https://t/", body: str = "", **headers: str) -> tuple[str, str]:
    vault = SecretVault()
    vault.register("pw", _HARD)
    sent_url, _, sent_body = vault.substitute_request(
        url, {name.replace("_", "-"): value for name, value in headers.items()}, body
    )
    return sent_url, sent_body


def test_a_password_arrives_unchanged_in_a_form() -> None:
    body = "user=alice&password={{secret:pw}}&next=/"
    for headers in ({"Content_Type": "application/x-www-form-urlencoded"}, {}):
        assert dict(parse_qsl(_request(body=body, **headers)[1])) == {
            "user": "alice",
            "password": _HARD,
            "next": "/",
        }


@pytest.mark.parametrize("headers", [{"Content_Type": "application/json; charset=utf-8"}, {}])
def test_a_password_arrives_unchanged_in_json(headers: dict[str, str]) -> None:
    _, body = _request(body='{"u": "alice", "p": "{{secret:pw}}"}', **headers)
    assert json.loads(body) == {"u": "alice", "p": _HARD}


def test_a_password_arrives_unchanged_in_xml_and_raw_in_text() -> None:
    _, xml = _request(body="<?xml version='1.0'?><p>{{secret:pw}}</p>")
    assert unescape(xml) == f"<?xml version='1.0'?><p>{_HARD}</p>"
    _, text = _request(body="p {{secret:pw}}", Content_Type="text/plain")
    assert text == f"p {_HARD}"


def test_a_password_arrives_unchanged_in_each_part_of_a_url() -> None:
    url, _ = _request("https://bob:{{secret:pw}}@t.test:8443/a/{{secret:pw}}/b?x=1&p={{secret:pw}}")
    parts = urlsplit(url)
    assert (parts.hostname, parts.port) == ("t.test", 8443)
    assert unquote(parts.password or "") == _HARD
    assert dict(parse_qsl(parts.query)) == {"x": "1", "p": _HARD}


def test_a_stored_url_and_host_are_used_as_they_are() -> None:
    vault = SecretVault()
    vault.register("reset.link", "https://t.test/reset?token=a1b2&u=5")
    vault.register("internal.host", "admin.t.test")

    assert vault.substitute_request("{{secret:reset.link}}", {}, "")[0] == (
        "https://t.test/reset?token=a1b2&u=5"
    )
    assert vault.substitute_request("https://{{secret:internal.host}}/x", {}, "")[0] == (
        "https://admin.t.test/x"
    )


def test_a_secret_with_line_breaks_cannot_add_a_header() -> None:
    vault = SecretVault()
    vault.register("key", "line1\r\nX-Admin: 1")

    with pytest.raises(UnknownPlaceholderError, match="line breaks"):
        vault.substitute_request("https://t/", {"X-Key": "{{secret:key}}"}, "")


def test_a_placeholder_in_replay_params_survives_the_query_encoding(vault: SecretVault) -> None:
    info = RequestInfo("1", "t", 443, "GET", "/x", "z=1", is_tls=True, created_at=datetime.now(UTC))
    changed = modified(
        info,
        b"GET /x?z=1 HTTP/1.1\r\n\r\n",
        {"params": {"p": "{{secret:alice.password}}", "q": "a b"}},
        placeholders=PLACEHOLDER_RE,
    )

    url = vault.substitute_request(changed.url, {}, "")[0]

    assert dict(parse_qsl(urlsplit(url).query)) == {"z": "1", "p": _PASSWORD, "q": "a b"}


# -- a second shell or an interpreter ----------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "bash -c 'mysql -p{{secret:evil}}'",
        'bash -lc "login {{secret:evil}}"',
        "sudo -u www sh -c 'login {{secret:evil}}'",
        "docker exec box sh -c 'login {{secret:evil}}'",
        "bash -c 'login '{{secret:evil}}",
        "eval login {{secret:evil}}",
        "ssh host login {{secret:evil}}",
        "echo $(bash -c 'login {{secret:evil}}')",
    ],
)
def test_a_value_an_inner_shell_would_run_is_refused(command: str) -> None:
    vault = SecretVault()
    vault.register("evil", "x;touch pwned")

    with pytest.raises(UnknownPlaceholderError, match="as a variable"):
        vault.substitute_shell(command)


@pytest.mark.skipif(sys.platform == "win32", reason="needs a real bash, as in the sandbox")
def test_harmless_values_and_the_suggested_form_work_with_an_inner_shell() -> None:
    vault = SecretVault()
    vault.register("plain", "abcDEF123")
    vault.register("evil", "x;touch pwned $(id) 'q'")

    assert vault.substitute_shell("bash -c 'login {{secret:plain}}'") == "bash -c 'login abcDEF123'"
    command = vault.substitute_shell("V={{secret:evil}} bash -c 'printf %s \"$V\"'")
    ran = subprocess.run(["bash", "-c", command], capture_output=True, text=True, check=True)  # noqa: S603, S607
    assert ran.stdout == "x;touch pwned $(id) 'q'"


@pytest.mark.skipif(sys.platform == "win32", reason="needs a real bash, as in the sandbox")
@pytest.mark.parametrize(
    "command",
    [
        "./curl {{secret:evil}}",
        "echo $(./curl {{secret:evil}})",
        'echo "$(./curl {{secret:evil}})"',
        "(./curl {{secret:evil}})",
        "true # it's a note\n./curl {{secret:evil}}",
        "true && V=1 ./curl \\\n {{secret:evil}}",
        'V={{secret:evil}}; cat <<< "$V"',
    ],
)
def test_what_the_program_really_receives(command: str, tmp_path: Path) -> None:
    vault = SecretVault()
    vault.register("evil", "a;touch${IFS}pwned'\"$(touch pwned)`touch pwned`")
    stand_in = tmp_path / "curl"
    stand_in.write_text('#!/bin/sh\nprintf %s "$1"\n', encoding="utf-8")
    stand_in.chmod(0o755)

    ran = subprocess.run(  # noqa: S603
        ["bash", "-c", vault.substitute_shell(command)],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
        cwd=tmp_path,
    )

    assert ran.stdout.strip() == vault.resolve("secret", "evil")
    assert list(tmp_path.iterdir()) == [stand_in]


def test_a_placeholder_in_a_comment_stays() -> None:
    vault = SecretVault()
    vault.register("evil", "x\ntouch pwned")
    command = "true # uses {{secret:evil}}"

    assert vault.substitute_shell(command) == command
