"""What the answers of a web origin say about headers, cookies, CORS and exposed files.

Pure functions: the same answers always give the same results.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit


if TYPE_CHECKING:
    from collections.abc import Mapping

FOREIGN_ORIGIN = "https://amberowl-check.invalid"
_STANDARD_FILES = (
    "/robots.txt",
    "/.well-known/security.txt",
    "/.git/HEAD",
    "/.env",
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
)
# Small and harmless: it asks for the name of one type only.
_INTROSPECTION = {"query": "{__schema{queryType{name}}}"}
_GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/v1/graphql")
# A page that does not exist, and an address that is no valid text.
_BROKEN_PATHS = ("/amberowl-check-404", "/%ff")
# What only shows up when error details are switched on.
_ERROR_DETAILS = {
    "a Python stack trace": re.compile(r"Traceback \(most recent call last\)"),
    "the Django debug page": re.compile(r"You're seeing this error because you have <code>DEBUG"),
    "a Node.js stack trace": re.compile(r"\bat [^\n<]{1,200}\.[cm]?[jt]s:\d+:\d+\)?"),
    "a Java stack trace": re.compile(r"\bat [\w.$<>]{3,200}\(\w+\.(?:java|kt|scala):\d+\)"),
    "a PHP error with a file path": re.compile(
        r"(?:Fatal error|Warning|Parse error|Notice)(?:</b>)?: .{1,500}? in (?:<b>)?/\S+", re.S
    ),
    "a PHP stack trace": re.compile(r"Stack trace:\s*(?:<[^>]{1,100}>\s*)*#0 "),
    "the Laravel error page": re.compile(r"window\.ignite\(|laravel-ignition|Whoops\\Exception"),
    "an ASP.NET error with details": re.compile(r"\[\w*Exception[^\]]*\]|<b>\s*Stack Trace:"),
    "a Ruby stack trace": re.compile(r"\.rb:\d+:in [`']"),
    "a Go stack trace": re.compile(r"goroutine \d+ \[running\]"),
}
_PAGE_LIMIT = 1_000_000
# Noted when the start page answers with an error, which can be a firewall or a removed site.
START_PAGE = "start page"
_MAX_TEXT = 160
_MARKUP = str.maketrans("<>[]`", "()()'")
_COOKIE_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_|~-]{1,80}")
_MAX_COOKIES = 50
_LOCAL_ENDINGS = (".localhost", ".test", ".local", ".internal", ".lan", ".home.arpa")
# Nobody listens on the port, or a firewall drops the connection.
_CLOSED = frozenset({"ConnectionRefusedError", "TimeoutError"})


@dataclass(frozen=True)
class CheckSpec:
    """A check that always runs; ``wstg`` is its number in the OWASP testing guide.

    Raise ``rules`` when the check judges the same answer differently than before: a
    re-test then no longer takes the difference for a fix.
    """

    id: str
    wstg: str
    name: str
    rules: int = 1


HEADERS = CheckSpec("AO-WEB-HEADERS", "WSTG-CONF-14", "security headers")
COOKIES = CheckSpec("AO-WEB-COOKIES", "WSTG-SESS-02", "cookie attributes")
CORS = CheckSpec("AO-WEB-CORS", "WSTG-CLNT-07", "cross-origin access")
FILES = CheckSpec("AO-WEB-FILES", "WSTG-CONF-04", "exposed standard files")
PLAIN_HTTP = CheckSpec("AO-WEB-PLAINHTTP", "WSTG-CRYP-03", "redirect to HTTPS")
ERRORS = CheckSpec("AO-WEB-ERRORS", "WSTG-ERRH-01", "error pages")
GRAPHQL = CheckSpec("AO-WEB-GRAPHQL", "WSTG-APIT-99", "GraphQL introspection")
WEB_CHECKS = (HEADERS, COOKIES, CORS, FILES, ERRORS, GRAPHQL, PLAIN_HTTP)


@dataclass
class CheckResult:
    """One check on one origin.

    ``status`` is ``done``, ``partial``, ``failed``, ``skipped`` or ``not_applicable``.
    ``leads`` are for an agent to confirm; ``findings`` name templates the output proves.
    """

    spec: CheckSpec
    asset: str
    status: str = "done"
    reason: str = ""
    observations: dict[str, str] = field(default_factory=dict[str, str])
    leads: list[str] = field(default_factory=list[str])
    findings: dict[str, list[str]] = field(default_factory=dict[str, list[str]])
    # For the comparison in a re-test only. No agent and no report shows it.
    data: dict[str, str] = field(default_factory=dict[str, str])

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.spec.id,
            "wstg": self.spec.wstg,
            "name": self.spec.name,
            "rules": self.spec.rules,
            "asset": self.asset,
            "status": self.status,
            "reason": self.reason,
            "observations": dict(sorted(self.observations.items())),
            "leads": sorted(self.leads),
            "findings": {name: sorted(facts) for name, facts in sorted(self.findings.items())},
            **({"data": dict(sorted(self.data.items()))} if self.data else {}),
        }


def clean(text: Any, limit: int = _MAX_TEXT) -> str:
    """Text of the target as one short printable line, without markup of ours."""
    line = "".join(ch if ch.isprintable() else " " for ch in str(text))
    line = " ".join(line.translate(_MARKUP).split())
    return line if len(line) <= limit else f"{line[: limit - 3]}..."


def bracketed(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def is_local(host: str) -> bool:
    """Whether ``host`` is this computer or a private address."""
    name = host.lower().strip("[]")
    try:
        return not ipaddress.ip_address(name).is_global
    except ValueError:
        return "." not in name or name.endswith(_LOCAL_ENDINGS)


def requests_for(url: str, *, plain_http: bool) -> list[dict[str, Any]]:
    """The requests of all web checks for one start URL, in a fixed order."""
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    requests: list[dict[str, Any]] = [
        {"url": url, "follow": True, "limit": _PAGE_LIMIT},
        {"url": url, "follow": True, "headers": {"Origin": FOREIGN_ORIGIN}},
        {"url": url, "follow": True, "headers": {"Origin": "null"}},
        *({"url": f"{origin}{path}"} for path in _STANDARD_FILES),
        *({"url": f"{origin}{path}"} for path in _BROKEN_PATHS),
        *({"url": f"{origin}{path}", "json": _INTROSPECTION} for path in _GRAPHQL_PATHS),
    ]
    if plain_http:
        requests.append({"url": f"http://{bracketed(parts.hostname or '')}/"})
    return requests


def header(answer: Mapping[str, Any], name: str) -> str:
    values = [str(v) for k, v in answer.get("headers") or [] if str(k).lower() == name]
    return ", ".join(values)


def _failure(answer: Mapping[str, Any]) -> str:
    if "error" in answer:
        return clean(answer["error"])
    return ""


def redirect_of(page: Mapping[str, Any]) -> str:
    """Where the start page leads when that is another origin, else ""."""
    if _failure(page) or not 300 <= page["status"] < 400:
        return ""
    return urljoin(str(page.get("url") or ""), header(page, "location"))


def unusable(result: CheckResult, page: Mapping[str, Any]) -> bool:
    """Whether ``page`` says nothing about the site, noted in ``result``."""
    if reason := _failure(page):
        result.status, result.reason = "failed", reason
    elif page["status"] in {401, 403} or page["status"] >= 500:
        # A login, a firewall or an error page, not the application.
        result.status = "failed"
        result.reason = f"the start page answered {page['status']}"
    elif 300 <= page["status"] < 400:
        result.status = "not_applicable"
        result.reason = f"redirects to another origin: {without_query(redirect_of(page))}"
    else:
        if not 200 <= page["status"] < 300:
            result.observations[START_PAGE] = f"answers {page['status']}"
        return False
    return True


def without_query(url: str) -> str:
    # It can carry a token.
    return clean(url.partition("?")[0].partition("#")[0])


def _headers(asset: str, page: Mapping[str, Any]) -> CheckResult:
    result = CheckResult(HEADERS, asset)
    if unusable(result, page):
        target = redirect_of(page)
        if target and urlsplit(target).hostname != urlsplit(asset).hostname:
            result.leads.append(
                f"the start page leads to {without_query(target)}, which was not checked"
            )
        return result
    policy = header(page, "content-security-policy")
    found = {
        "x-content-type-options": header(page, "x-content-type-options"),
    }
    if "html" in header(page, "content-type").lower():
        frame = header(page, "x-frame-options")
        found |= {
            "content-security-policy": policy,
            "referrer-policy": header(page, "referrer-policy"),
            "x-frame-options": frame or ("frame-ancestors" in policy.lower() and "by CSP") or "",
        }
    host = urlsplit(asset).hostname or ""
    if asset.startswith("https:") and not is_local(host):
        found["strict-transport-security"] = header(page, "strict-transport-security")
    result.observations |= {
        # A nonce is new in every answer.
        name: re.sub(r"'nonce-[^']*'", "'nonce-*'", clean(value, 400)) if value else "missing"
        for name, value in found.items()
    }
    if missing := [name for name, value in found.items() if not value]:
        result.findings["headers"] = [f"{asset}: {name}" for name in missing]
    return result


def _cookies(asset: str, page: Mapping[str, Any]) -> CheckResult:
    result = CheckResult(COOKIES, asset)
    if unusable(result, page):
        return result
    sets = [
        str(value)
        for headers in [*(page.get("hops") or []), page.get("headers") or []]
        for key, value in headers
        if str(key).lower() == "set-cookie"
    ]
    without: dict[str, set[str]] = {}
    wanted = ["httponly", "samesite", *(["secure"] if asset.startswith("https:") else [])]
    for cookie in sets[:_MAX_COOKIES]:
        head, *attributes = cookie.split(";")
        # The name only: the value can be a session.
        name, equals, _value = head.strip().partition("=")
        if not equals or not _COOKIE_NAME.fullmatch(name):
            # Without a name the text is the value. Anything else is no name but a message.
            name = "(invalid name)"
        flags = {part.partition("=")[0].strip().lower() for part in attributes}
        # A cookie can be set more than once. The unsafe time counts.
        without.setdefault(name, set()).update(flag for flag in wanted if flag not in flags)
    for name, flags in without.items():
        missing = [flag for flag in wanted if flag in flags]
        result.observations[name] = f"without {', '.join(missing)}" if missing else "all set"
        if missing:
            result.leads.append(f"cookie {name} is set without {', '.join(missing)}")
    if not sets:
        result.observations["cookies"] = "none on the start page"
    return result


def _cors(
    asset: str, page: Mapping[str, Any], foreign: Mapping[str, Any], null: Mapping[str, Any]
) -> CheckResult:
    result = CheckResult(CORS, asset)
    if unusable(result, page):
        return result
    for answer in (foreign, null):
        # A 403 is fine here: the server refuses the origin.
        if _failure(answer) or answer["status"] >= 500:
            result.status = "failed"
            result.reason = _failure(answer) or f"an answer with status {answer['status']}"
            return result
    for label, sent, answer in (
        ("a foreign origin", FOREIGN_ORIGIN, foreign),
        ("the origin null", "null", null),
    ):
        allowed = header(answer, "access-control-allow-origin").strip()
        credentials = header(answer, "access-control-allow-credentials").lower() == "true"
        if allowed == sent:
            how = "with credentials" if credentials else "without credentials"
            result.observations[label] = f"allowed {how}"
            result.leads.append(f"{label} is allowed {how} on the start page")
        else:
            result.observations[label] = "any origin, no credentials" if allowed == "*" else "no"
    return result


def _is_api_description(body: str) -> bool:
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        # A long description is cut off by the read limit.
        return re.match(r'\s*\{\s*"(?:openapi|swagger)"\s*:', body) is not None
    return isinstance(document, dict) and ("openapi" in document or "swagger" in document)


def _exposed(path: str, body: str) -> str:
    """What the content proves, or "" - many sites answer 200 to every path."""
    if path == "/.git/HEAD" and re.match(r"(ref: refs/|[0-9a-f]{40}\s*$)", body):
        return "Git repository is readable"
    if path == "/.env" and re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=", body) and "<html" not in body:
        return "environment file is readable (values not shown here)"
    if path in {"/openapi.json", "/swagger.json", "/v3/api-docs"} and _is_api_description(body):
        return "API description is readable"
    return ""


def _file_failure(answer: Mapping[str, Any]) -> str:
    if reason := _failure(answer):
        return reason
    status = answer["status"]
    return f"an answer with status {status}" if status >= 500 else ""


def _files(asset: str, page: Mapping[str, Any], answers: list[Mapping[str, Any]]) -> CheckResult:
    result = CheckResult(FILES, asset)
    if not _failure(page) and page["status"] in {401, 403} and unusable(result, page):
        return result
    failed = [reason for answer in answers if (reason := _file_failure(answer))]
    if failed:
        result.status = "failed" if len(failed) == len(answers) else "partial"
        result.reason = failed[0]
    if _failure(page):
        result.observations[START_PAGE] = "gives no answer"
    elif page["status"] >= 400:
        result.observations[START_PAGE] = f"answers {page['status']}"
    for path, answer in zip(_STANDARD_FILES, answers, strict=True):
        if _file_failure(answer):
            continue
        if answer["status"] in {401, 403}:
            result.observations[path] = f"refused ({answer['status']})"
            continue
        if answer["status"] not in {200, 404, 410}:
            # A redirect or an error says nothing about the file.
            result.observations[path] = f"answers {answer['status']}"
            continue
        body = str(answer["body"]) if answer["status"] == 200 else ""
        if what := _exposed(path, body):
            result.observations[path] = what
            result.leads.append(f"{path}: {what}")
        elif path == "/robots.txt" and re.search(r"(?im)^[ \t]*(user-agent|disallow)[ \t]*:", body):
            paths = sorted(set(re.findall(r"(?im)^[ \t]*disallow[ \t]*:[ \t]*(\S+)", body)))
            listed = clean(", ".join(paths[:20]), 400) or "nothing"
            result.observations[path] = f"names {listed}"
        elif path.endswith("security.txt"):
            present = re.search(r"(?im)^[ \t]*contact[ \t]*:", body) is not None
            result.observations[path] = "present" if present else "missing"
        else:
            result.observations[path] = "not found"
    return result


def _errors(asset: str, page: Mapping[str, Any], answers: list[Mapping[str, Any]]) -> CheckResult:
    result = CheckResult(ERRORS, asset)
    if unusable(result, page):
        return result
    for path, answer in zip(_BROKEN_PATHS, answers, strict=True):
        if reason := _failure(answer):
            result.status, result.reason = "partial", reason
        elif answer["status"] in {401, 403} or 300 <= answer["status"] < 400:
            result.observations[path] = f"answers {answer['status']}"
        else:
            body = str(answer["body"])
            shown = [name for name, pattern in _ERROR_DETAILS.items() if pattern.search(body)]
            result.observations[path] = f"shows {', '.join(shown)}" if shown else "no details"
            if shown:
                result.leads.append(f"{path}: the error page shows {', '.join(shown)}")
    if not result.observations:
        result.status = "failed"
    return result


def _graphql_state(answer: Mapping[str, Any]) -> str:
    if answer["status"] in {404, 405, 410}:
        return "not found"
    try:
        document = json.loads(str(answer["body"]))
    except (ValueError, RecursionError):
        document = None
    if isinstance(document, dict):
        data = document.get("data")
        if isinstance(data, dict) and data.get("__schema"):
            return "introspection answers"
        if document.get("errors") and answer["status"] in {200, 400}:
            return "refused introspection"
    return "not found" if answer["status"] == 200 else f"answers {answer['status']}"


def _graphql(asset: str, page: Mapping[str, Any], answers: list[Mapping[str, Any]]) -> CheckResult:
    result = CheckResult(GRAPHQL, asset)
    if unusable(result, page):
        return result
    for path, answer in zip(_GRAPHQL_PATHS, answers, strict=True):
        if reason := _failure(answer):
            result.status, result.reason = "partial", reason
            continue
        result.observations[path] = state = _graphql_state(answer)
        if state == "introspection answers":
            result.leads.append(f"{path}: GraphQL describes its whole schema without a login")
    if not result.observations:
        result.status = "failed"
    return result


def _plain_http(asset: str, answer: Mapping[str, Any] | None, reason: str) -> CheckResult:
    result = CheckResult(PLAIN_HTTP, asset)
    if answer is None:
        result.status, result.reason = "not_applicable", reason
        return result
    if failure := _failure(answer):
        if failure in _CLOSED:
            refused = failure == "ConnectionRefusedError"
            result.observations["http"] = "not reachable" if refused else "no answer in time"
        else:
            result.status, result.reason = "failed", failure
        return result
    location = header(answer, "location")
    if 200 <= answer["status"] < 300:
        result.observations["http"] = "serves content"
        host = urlsplit(asset).hostname or ""
        result.findings["plain_http"] = [f"http://{bracketed(host)}/ answers {answer['status']}"]
    elif 300 <= answer["status"] < 400 and location.lower().startswith("https:"):
        result.observations["http"] = "redirects to HTTPS"
    else:
        result.observations["http"] = f"answers {answer['status']} without a redirect to HTTPS"
    return result


def evaluate(
    asset: str, answers: list[dict[str, Any]], *, plain_http_reason: str = ""
) -> list[CheckResult]:
    """Results of all web checks for the answers to :func:`requests_for`."""
    page, foreign, null, *others = answers
    rest = iter(others)
    files: list[Mapping[str, Any]] = [next(rest) for _ in _STANDARD_FILES]
    broken: list[Mapping[str, Any]] = [next(rest) for _ in _BROKEN_PATHS]
    graphql: list[Mapping[str, Any]] = [next(rest) for _ in _GRAPHQL_PATHS]
    return [
        _headers(asset, page),
        _cookies(asset, page),
        _cors(asset, page, foreign, null),
        _files(asset, page, files),
        _errors(asset, page, broken),
        _graphql(asset, page, graphql),
        _plain_http(asset, next(rest, None), plain_http_reason),
    ]
