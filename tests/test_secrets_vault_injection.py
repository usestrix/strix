"""A stored value stays data: it never runs as code and never changes a request."""

from __future__ import annotations

import json
import shlex
import subprocess
import sys
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, unquote, urlsplit

import pytest

from strix.core.secrets_vault import PLACEHOLDER_RE, SecretVault, UnknownPlaceholderError
from strix.tools.proxy.backend import RequestInfo
from strix.tools.proxy.message import modified


if TYPE_CHECKING:
    from pathlib import Path

# Fake test-only values.
_PLAIN = "tok-9f8e7d6c5b4a"
_HARD = "a&b=c\"d'<e>%41+f g/ü"


def _vault(value: str) -> SecretVault:
    vault = SecretVault()
    vault.register("x", value)
    return vault


def _request(url: str = "https://t/", body: str = "", content_type: str = "") -> tuple[str, str]:
    headers = {"Content-Type": content_type} if content_type else {}
    sent_url, _, sent_body = _vault(_HARD).substitute_request(url, headers, body)
    return sent_url, sent_body


# -- shell commands ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cat <<EOF\n{{secret:x}}\nEOF",
        "echo $'{{secret:x}}'",
        "echo `echo {{secret:x}}`",
        'echo "`echo {{secret:x}}`"',
        "echo 'open {{secret:x}}",
        "echo $(case x in x) echo {{secret:x}};; esac)",
        'echo "${a:-"{{secret:x}}"}"',
    ],
)
def test_where_quoting_cannot_be_followed_only_a_harmless_value_is_filled_in(command: str) -> None:
    assert _vault(_PLAIN).substitute_shell(command) == command.replace("{{secret:x}}", _PLAIN)
    with pytest.raises(UnknownPlaceholderError, match="as a variable"):
        _vault("two words").substitute_shell(command)


def test_no_value_is_filled_in_after_a_backslash() -> None:
    with pytest.raises(UnknownPlaceholderError, match="backslash"):
        _vault(_PLAIN).substitute_shell("echo \\{{secret:x}}")


@pytest.mark.parametrize("before", ["grep 'cost$' f", "echo '<<'", "echo $$ ${HOME}", "echo a\\`b"])
def test_lookalikes_of_untracked_quoting_do_not_get_in_the_way(before: str) -> None:
    filled = _vault("two words").substitute_shell(f"{before}; curl -u {{{{secret:x}}}}")
    assert filled == f"{before}; curl -u 'two words'"


_COMMANDS = [
    "bash -c 'echo {{secret:x}}'",
    'bash -c "echo {{secret:x}}"',
    'bash -o pipefail -c "echo {{secret:x}}"',
    'bash -c \\\n "echo {{secret:x}}"',
    'sh -c -- "echo {{secret:x}}"',
    'bash -c -x "echo {{secret:x}}"',
    'bash -ce "echo {{secret:x}}"',
    'bash -O extglob -c "echo {{secret:x}}"',
    'bash -c 2>/dev/null "echo {{secret:x}}"',
    '"bash" -c "echo {{secret:x}}"',
    "/bin/sh -c {{secret:x}}",
    'echo "echo {{secret:x}}" | sh',
    "echo {{secret:x}} | bash",
    'bash <<< "echo {{secret:x}}"',
    'bash <(echo "echo {{secret:x}}")',
    'trap "echo {{secret:x}}" EXIT',
    'CMD="echo {{secret:x}}"; bash -c "$CMD"',
    "bash -c V={{secret:x}}",
    "eval echo {{secret:x}}",
    "eval V={{secret:x}}",
    'echo "\\$(" ; echo "{{secret:x}}" ; echo ")"',
    'echo "$$(" ; echo "{{secret:x}}" ; echo ")"',
    "awk 'BEGIN{system(\"echo {{secret:x}}\")}'",
    "echo $(( {{secret:x}} ))",
    "[[ {{secret:x}} -eq 0 ]]",
    "cat <<EOF\n{{secret:x}}\nEOF",
    "echo ${a:- #{{secret:x}}}",
    "echo $(bash -c 'echo {{secret:x}}')",
    "python3 -c\"print('{{secret:x}}')\"",
    "perl -le'print \"{{secret:x}}\"'",
    "echo \"import os; os.system('{{secret:x}}')\" | python3",
    "python3 <<< \"import os; os.system('{{secret:x}}')\"",
    'echo "echo {{secret:x}}" | source /dev/stdin',
    'echo "echo {{secret:x}}" | sh /dev/stdin',
    'echo "echo {{secret:x}}" | $SHELL',
    '$SHELL -c "echo {{secret:x}}"',
    'echo "echo {{secret:x}}" > r.txt; sh r.txt',
    'curl "$(if true; then case a in a) echo {{secret:x}};; esac; fi)"',
    'curl "$\\\n(echo {{secret:x}})"',
    "echo $[ {{secret:x}} ]",
    "curl http://h $[ {{secret:x}} ]",
    'X=a\\ curl eval "echo {{secret:x}}"',
    'X="\\" curl " eval "echo {{secret:x}}"',
    'eval >|curl "echo {{secret:x}}"',
    'eval >&curl "echo {{secret:x}}"',
    "echo $(( V={{secret:x}} ))",
    "a[{{secret:x}}]=1",
    "read {{secret:x}} <<< 1",
    'curl "x\\" {{secret:x}}',
    "curl $(printf {{secret:x}}",
    "su root -c 'login {{secret:x}}'",
    "printf %s {{secret:x}}",
    'printf %s "$(printf %s {{secret:x}})"',
    "V={{secret:x}} bash -c 'printf %s \"$V\"'",
    'V={{secret:x}}; printf %s "$V"',
]


@pytest.mark.skipif(sys.platform == "win32", reason="needs a real bash, as in the sandbox")
@pytest.mark.parametrize("command", _COMMANDS)
def test_a_value_never_runs_as_a_command(command: str, tmp_path: Path) -> None:
    payloads = [
        "ab;touch pwned",
        "ab$(touch pwned)",
        "ab`touch pwned`",
        "a[$(touch pwned)]",
        "ab\ntouch pwned",
        "ab';touch pwned;'",
        'ab";touch pwned;"',
    ]
    for payload in payloads:
        try:
            filled = _vault(payload).substitute_shell(command)
        except UnknownPlaceholderError:
            continue
        subprocess.run(  # noqa: S603
            ["bash", "-c", filled],  # noqa: S607
            capture_output=True,
            check=False,
            cwd=tmp_path,
            timeout=20,
        )
        assert not (tmp_path / "pwned").exists(), filled


@pytest.mark.parametrize(
    "command",
    [
        "perl -e 'print(\"{{secret:x}}\")'",
        "perl -E 'say \"{{secret:x}}\"'",
        "ruby -e 'puts \"{{secret:x}}\"'",
        "python3 -c 'print({{secret:x}})'",
        "python3 -I -W ignore -c 'print({{secret:x}})'",
        "node --eval 'console.log({{secret:x}})'",
        "ssh host login {{secret:x}}",
        "su - www -c {{secret:x}}",
        "watch -n1 {{secret:x}}",
        "sqlmap -u http://h --eval=\"h=('{{secret:x}}')\"",
        "mongosh --eval \"db.auth('admin','{{secret:x}}')\"",
        "python3 -m timeit -n1 {{secret:x}}",
        "expect -c 'send \"{{secret:x}}\"'",
        "tmux send-keys {{secret:x}} Enter",
        "mysql -e 'select \"{{secret:x}}\"'",
        "nxc smb h -x 'net user a {{secret:x}}'",
        "sshpass -p pw ssh u@h login {{secret:x}}",
        "docker exec box login {{secret:x}}",
    ],
)
def test_code_positions_need_a_variable_unless_the_value_is_harmless(command: str) -> None:
    with pytest.raises(UnknownPlaceholderError, match="as a variable"):
        _vault("__import__(chr(111))").substitute_shell(command)
    assert _PLAIN in _vault(_PLAIN).substitute_shell(command)


@pytest.mark.parametrize(
    "command",
    [
        "mysql -u root -p{{secret:x}} -e 'select 1'",
        "sshpass -p {{secret:x}} ssh -o StrictHostKeyChecking=no u@h id",
        "nxc ssh h -u u -p {{secret:x}}",
        "curl -u me:{{secret:x}} https://t | awk '{print $1}'",
        "python3 exploit.py --password {{secret:x}}",
        "/usr/bin/curl -u me:{{secret:x}} https://t",
        "./tools/jwt_tool.py -p {{secret:x}}",
        "for i in 1 2; do timeout 5s curl -u me:{{secret:x}} https://t; done",
        "V={{secret:x}} bash login.sh",
        "H='a b' V={{secret:x}} login",
        "hydra -l a -p {{secret:x}} ssh://h",
        "curl --data-urlencode password={{secret:x}} https://t",
        "jq -n --arg p {{secret:x}} '{password: $p}'",
    ],
)
def test_common_tools_take_any_password_as_an_argument(command: str) -> None:
    words = shlex.split(_vault(_HARD).substitute_shell(command))

    assert any(word.endswith(_HARD) for word in words)


@pytest.mark.parametrize(
    ("command", "value", "hint"),
    [
        ("curl -d 'user=a&password={{secret:x}}' https://t", "x&y+z%41w", "--data-urlencode"),
        ("curl 'https://t/?a=1&p={{secret:x}}'", "x+y/z==", "--data-urlencode"),
        ('curl --json \'{"password":"{{secret:x}}"}\' https://t', 'ab"cd\\n12', "jq -n"),
    ],
)
def test_a_value_the_server_would_read_differently_is_refused(
    command: str, value: str, hint: str
) -> None:
    with pytest.raises(UnknownPlaceholderError, match=hint):
        _vault(value).substitute_shell(command)


@pytest.mark.parametrize(
    "filler",
    ["a/" * 50_000, "echo $(x);" * 10_000, "A=b " * 25_000],
    ids=["path", "substitutions", "assignments"],
)
def test_a_very_long_command_is_read_quickly(filler: str) -> None:
    started = time.monotonic()
    filled = _vault("two words").substitute_shell(f"{filler}; curl -u {{{{secret:x}}}}")
    assert filled.endswith("curl -u 'two words'")
    with pytest.raises(UnknownPlaceholderError):
        _vault("two words").substitute_shell(f"{filler} {{{{secret:x}}}}")
    assert time.monotonic() - started < 5


def test_typed_input_takes_only_harmless_values_found_in_the_target() -> None:
    vault = _vault("my own; pass")
    bad, _ = vault.register_found("db_password", "Zq;id;#k9w", "found", limit=9)
    good, _ = vault.register_found("db_password", "Zq7id-k9w", "found", limit=9)

    with pytest.raises(UnknownPlaceholderError, match="exec_command"):
        vault.substitute_typed(f"{{{{secret:{bad}}}}}\n")
    assert vault.substitute_typed(f"{{{{secret:{good}}}}}\n") == "Zq7id-k9w\n"
    assert vault.substitute_typed("{{secret:x}}\n") == "my own; pass\n"


# -- requests ---------------------------------------------------------------------------


@pytest.mark.parametrize("query", ["next=/a?z={{secret:x}}", "q=why?{{secret:x}}"])
def test_a_question_mark_in_a_parameter_does_not_stop_the_encoding(query: str) -> None:
    want = {name: value.replace("{{secret:x}}", _HARD) for name, value in parse_qsl(query)}
    url, body = _request(f"https://t/x?{query}", f"{query}&a=1")

    assert dict(parse_qsl(urlsplit(url).query)) == want
    assert dict(parse_qsl(body)) == {**want, "a": "1"}


def test_a_value_sent_in_a_path_is_masked_when_it_comes_back() -> None:
    vault = _vault(_HARD)
    url, _, _ = vault.substitute_request("https://t/reset/{{secret:x}}", {}, "")

    assert unquote(urlsplit(url).path) == f"/reset/{_HARD}"
    assert vault.mask(url) == "https://t/reset/[masked:x]"


def test_a_value_cannot_move_a_request_to_another_host() -> None:
    for value in ("@evil.test", ".evil.test"):
        with pytest.raises(UnknownPlaceholderError, match="no host name"):
            _vault(value).substitute_request("https://t.test{{secret:x}}/", {}, "")

    base = _vault("https://t.test").substitute_request("{{secret:x}}/a", {}, "")[0]
    assert base == "https://t.test/a"


def test_a_string_inside_a_json_string_is_escaped_twice() -> None:
    query = 'mutation{login(p:\\"{{secret:x}}\\")}'
    _, body = _request(body=f'{{"query":"{query}"}}', content_type="application/json")

    inner = json.loads(body)["query"]
    assert json.loads(inner[inner.index('"') : inner.rindex('"') + 1]) == _HARD


@pytest.mark.parametrize(
    ("value", "content_type", "body", "sent"),
    [
        ('{"k":"v-long"}', "application/json", "{{secret:x}}", '{"k":"v-long"}'),
        ("a b&c-long", "multipart/form-data; boundary=x", "p={{secret:x}}", "p=a b&c-long"),
        ("a=1&b 2-long", "", "x=1&{{secret:x}}", "x=1&a=1&b 2-long"),
        ("a<b>&c-long", "text/xml", "<p>{{secret:x}}</p>", "<p>a&lt;b&gt;&amp;c-long</p>"),
        ('a"b-long', "", '["{{secret:x}}"]', '["a\\"b-long"]'),
        ('a"b-long', "", '{\n  "p": "{{secret:x}}"}', '{\n  "p": "a\\"b-long"}'),
    ],
)
def test_a_body_is_encoded_by_its_type_and_only_where_a_value_stands(
    value: str, content_type: str, body: str, sent: str
) -> None:
    headers = {"content-type": content_type} if content_type else {}
    assert _vault(value).substitute_request("https://t/", headers, body)[2] == sent


@pytest.mark.parametrize(
    ("value", "url", "sent"),
    [
        ("a?b#c d", "https://t/p/{{secret:x}}", "https://t/p/a%3Fb%23c%20d"),
        ("a=1&b=2-long", "https://t/x?{{secret:x}}", "https://t/x?a=1&b=2-long"),
    ],
)
def test_a_url_value_is_encoded_for_its_part(value: str, url: str, sent: str) -> None:
    assert _vault(value).substitute_request(url, {}, "")[0] == sent


@pytest.mark.parametrize("line_break", ["\r", "\n", "\r\n"])
def test_no_line_break_reaches_a_header(line_break: str) -> None:
    with pytest.raises(UnknownPlaceholderError, match="line breaks"):
        _vault(f"a{line_break}X: 1-long").substitute_request(
            "https://t/", {"A": "{{secret:x}}"}, ""
        )


def test_a_declared_plain_text_body_is_not_form_encoded() -> None:
    _, body = _request(body="password={{secret:x}}", content_type="text/plain")

    assert body == f"password={_HARD}"


def test_cookie_attributes_are_not_secrets() -> None:
    date = "Wed, 21 Oct 2026 07:28:00 GMT"
    vault = _vault(f"sid=abcdef123456789; Path=/; Secure; HttpOnly; Expires={date}")

    assert vault.mask(f"Date: {date} abcdef123456789") == f"Date: {date} [masked:x]"


def test_a_placeholder_already_in_the_url_survives_added_params() -> None:
    info = RequestInfo("1", "t", 443, "GET", "/", "", is_tls=True, created_at=datetime.now(UTC))
    changed = modified(
        info,
        b"GET / HTTP/1.1\r\n\r\n",
        {"url": "https://t/x?t={{secret:x}}", "params": {"z": "1"}},
        placeholders=PLACEHOLDER_RE,
    )
    url = _vault(_HARD).substitute_request(changed.url, {}, "")[0]

    assert dict(parse_qsl(urlsplit(url).query)) == {"t": _HARD, "z": "1"}
