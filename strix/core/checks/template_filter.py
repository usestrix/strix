"""Which nuclei templates a fixed check may run: those that only read.

An allow list on purpose. A template with a field this file does not know is left out, and
so is every template that runs a command, waits, writes, signs in or talks to a third
party. The agents can still use such templates where they are appropriate.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

import yaml


if TYPE_CHECKING:
    from collections.abc import Iterator

_TOP = {"id", "info", "http", "flow", "variables"}
_REQUEST = {
    "cookie-reuse",
    "disable-cookie",
    "extractors",
    "headers",
    "id",
    "matchers",
    "matchers-condition",
    "max-size",
    "method",
    "name",
    "path",
    "raw",
    "read-all",
    "req-condition",
    "skip-variables-check",
    "stop-at-first-match",
}
_TAGS = {
    "brute-force",
    "bruteforce",
    "default-login",
    "dos",
    "file-upload",
    "fileupload",
    "fuzz",
    "fuzzing",
    "honeypot",
    "intrusive",
    "oast",
    "oob",
    "phishing",
}
# Servers that report a callback. The target must not contact anybody because of a check.
_CALLBACK = re.compile(r"interactsh|interact\.sh|\boast\.|burpcollaborator|webhook\.site", re.I)
# The target may be asked for something of its own network at most.
_ELSEWHERE = re.compile(r"(https?|ftp|ldap|rmi)://(?!0|127\.|localhost|\{\{)", re.I)
# One request after the other. Other flows can hold code.
_FLOW = re.compile(r"\s*http\(\d\)(\s*&&\s*http\(\d\))*\s*")
# What a template may calculate. Anything else could hide what it sends.
_FUNCTIONS = {
    *("base64", "concat", "date_time", "generate_jwt", "hex_decode", "hmac", "md5"),
    *("rand_base", "rand_int", "rand_text_alpha", "rand_text_alphanumeric", "randbase"),
    *("repeat", "to_lower", "to_number", "to_unix_time", "unix_time", "unixtime", "url_encode"),
}
_ADDRESS = re.compile(r"\{\{(BaseURL|RootURL)\}\}(?=[/?]|$)")
_REQUEST_LINE = re.compile(r"(GET|HEAD) /\S* HTTP/1\.1\s*")
_WRITES = re.compile(
    r"creat|delet|remov|insert|install|upload(?!s?/)|regist|reset|logout|updat(?!exml)"
    r"|activat|enabl|disabl|shutdown|reboot|restart|increase|/cron|switch_back|loginas"
    r"|outfile|dumpfile|writeto|(?<![a-z])(add|put|save|write|set|new|edit|purge|clear)(?![a-z])"
    r"|(>|%3e)(\s|%20|\+)*(/|%2f|\{\{|\w+\.txt)",
    re.I,
)
_RUNS = re.compile(
    r"(?<![a-z])(cmd|command|exec|execute|shell_exec|passthru|popen|system\(|eval|sleep|waitfor"
    r"|benchmark|pg_sleep|whoami|ifconfig|ipconfig|phpinfo|proxycommand)(?![a-z])"
    r"|getruntime|processbuilder|utility\.execute|<\?php|/bin/|cat(\s|%20|\+|\$ifs)|\$\(|\$ifs|`"
    r"|(;|%3b|\||%7c)[\s+]*(id|ls|dir|pwd|cat)\b",
    re.I,
)


def _raw_reason(raw: str) -> str:
    text = raw.lstrip()
    if not _REQUEST_LINE.fullmatch(text.splitlines()[0] if text else ""):
        return "request line"
    if re.findall(r"(?im)^host:\s*(.*?)\s*$", text) != ["{{Hostname}}"]:
        return "host"
    return "body" if re.search(r"\n\s*\n", text.strip()) else ""


def _requests(template: dict[str, Any]) -> Iterator[str]:
    for block in template["http"]:
        headers = "\n".join(f"{k}: {v}" for k, v in (block.get("headers") or {}).items())
        for raw in block.get("raw") or []:
            yield str(raw)
        for path in block.get("path") or []:
            yield f"{path}\n{headers}"


def request_count(template: dict[str, Any]) -> int:
    return sum(1 for _ in _requests(template))


def _block_reason(block: dict[str, Any]) -> str:
    if unknown := set(block) - _REQUEST:
        return f"field {min(unknown)}"
    if str(block.get("method", "GET")) not in {"GET", "HEAD"}:
        return "method"
    if block.get("raw") and block.get("headers"):
        return "headers beside a raw request"
    for raw in block.get("raw") or []:
        if reason := _raw_reason(str(raw)):
            return reason
    if any(not _ADDRESS.match(str(path)) for path in block.get("path") or []):
        return "address"
    return ""


def unknown_functions(sent: str) -> set[str]:
    parts = re.findall(r"\{\{(.*?)\}\}", sent, re.S)
    return {name for part in parts for name in re.findall(r"(\w+)\s*\(", part)} - _FUNCTIONS


def tags_of(template: dict[str, Any]) -> set[str]:
    return {tag.strip().lower() for tag in str(template["info"].get("tags", "")).split(",")}


class _Loader(yaml.SafeLoader):  # type: ignore[misc]
    """Without references: a few nested ones grow to gigabytes."""

    def compose_node(self, parent: yaml.Node | None, index: int) -> yaml.Node | None:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("a reference")
        node: yaml.Node | None = super().compose_node(parent, index)
        return node


def parse(text: str) -> dict[str, Any]:
    template = yaml.load(text, _Loader)  # noqa: S506  # nosec B506 - based on SafeLoader
    if not isinstance(template, dict):
        raise TypeError("not a template")
    return template


def reason_against(text: str) -> str:  # noqa: PLR0911
    """Why the template ``text`` must not run as a fixed check, or ""."""
    try:
        template = parse(text)
        if unknown := set(template) - _TOP:
            return f"field {min(unknown)}"
        if bad := tags_of(template) & _TAGS:
            return f"tag {min(bad)}"
        if "flow" in template and not _FLOW.fullmatch(str(template["flow"])):
            return "flow"
        for block in template["http"]:
            if reason := _block_reason(block):
                return reason
        sent = "\n".join([*_requests(template), str(template.get("variables") or "")])
        # Also as the target reads it: a command can be encoded, even twice.
        sent = "\n".join([sent, unquote(sent), unquote(unquote(sent))])
    except (yaml.YAMLError, AttributeError, KeyError, TypeError, ValueError, IndexError):
        return "not readable"
    if not request_count(template):
        return "no request"
    # The references may name such a server, the part that runs may not.
    if _CALLBACK.search(text.partition("\nhttp:")[2]) or _CALLBACK.search(sent):
        return "callback server"
    if unknown_functions(sent):
        return "function"
    if _ELSEWHERE.search(sent):
        return "another host"
    if _WRITES.search(sent):
        return "could change something"
    return "runs a command or waits" if _RUNS.search(sent) else ""
