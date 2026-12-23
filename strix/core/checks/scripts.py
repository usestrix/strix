"""What the scripts of the start page say: known vulnerable libraries and source maps.

Scripts of the target itself are read. Those of other hosts are judged by their address
only and never requested. The library rules come from retire and ship with the sandbox.
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any, NamedTuple
from urllib.parse import urljoin, urlsplit

from strix.core.checks import web


if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

LIBRARIES = web.CheckSpec("AO-WEB-LIBS", "WSTG-CONF-01", "JavaScript libraries")
SOURCE_MAPS = web.CheckSpec("AO-WEB-SOURCEMAPS", "WSTG-CONF-04", "source maps")
SCRIPT_CHECKS = (LIBRARIES, SOURCE_MAPS)
RULES_KEY = "rules"
MAX_SCRIPTS = 30
# Longer addresses would not fit into one command.
_MAX_ADDRESS = 1000
_MAX_BYTES = 5_000_000
_FOLDER = "/tmp/amberowl-checks"  # noqa: S108  # nosec B108 - inside the sandbox
_MAP_FIELD = re.compile(r'"(?:mappings|sources|sourcesContent|sections)"\s*:')
# A build writes a new one into the file name each time.
_HASH = re.compile(r"[.\-_](?=[\w-]*\d)[A-Za-z0-9_-]{6,}(?=\.)")
_SEVERITIES = ("critical", "high", "medium", "low")

# Uses the matching code of retire itself. Prints matches only, never a script.
_NODE = """\
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const job = JSON.parse(process.argv[1]);
const root = require('child_process').execFileSync('npm', ['root', '-g']).toString().trim();
const retire = require(path.join(root, 'retire/lib/retire.js'));
const rules = JSON.parse(retire.replaceVersion(fs.readFileSync(job.rules, 'utf8')));
const hasher = { sha1: (data) => crypto.createHash('sha1').update(data).digest('hex') };
const seen = job.scripts.map(({ url, file }) => {
  try {
    const name = path.posix.basename(new URL(url).pathname);
    let found = file ? retire.scanFileContent(fs.readFileSync(file, 'utf8'), rules, hasher) : [];
    if (!found.length) found = retire.scanUri(url, rules);
    if (!found.length) found = retire.scanFileName(name, rules);
    return found.map(({ component, version, vulnerabilities }) => ({
      component, version,
      vulnerabilities: (vulnerabilities || []).map(({ below, severity, identifiers }) => ({
        below, severity, cve: identifiers?.CVE, advisory: identifiers?.githubID,
        summary: identifiers?.summary,
      })),
    }));
  } catch { return null; }
});
console.log(JSON.stringify(seen));
"""


class Scripts(NamedTuple):
    """The addresses of the scripts of a page."""

    own: list[str]
    others: list[str]
    too_long: int = 0


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.base = ""
        self.sources: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "base" and not self.base:
            self.base = values.get("href") or ""
        elif tag == "script" and (source := values.get("src")):
            self.sources.append(source.strip())


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parts = urlsplit(url)
    return parts.scheme, parts.hostname, parts.port or {"https": 443, "http": 80}.get(parts.scheme)


def scripts_of(page: Mapping[str, Any]) -> Scripts:
    """The addresses of the scripts in ``page``: of its own origin, and of others."""
    parser = _Page()
    parser.feed(str(page["body"]))
    address = str(page.get("url") or "")
    base = urljoin(address, parser.base)
    own: dict[str, None] = {}
    others: dict[str, None] = {}
    too_long = 0
    for source in parser.sources:
        try:
            url = urljoin(base, source).partition("#")[0]
            parts = urlsplit(url)
            # Without a login in the address.
            url = parts._replace(netloc=parts.netloc.rpartition("@")[2]).geturl()
            same = _origin(url) == _origin(address)
        except ValueError:
            continue
        if parts.scheme not in {"http", "https"}:
            continue
        if len(url) > _MAX_ADDRESS:
            too_long += 1
        else:
            (own if same else others)[url] = None
    return Scripts(list(own), list(others), too_long)


def script_requests(own: list[str]) -> list[dict[str, Any]]:
    return [
        {"url": url, "follow": True, "limit": _MAX_BYTES, "save": f"{_FOLDER}/{number}.js"}
        for number, url in enumerate(own[:MAX_SCRIPTS])
    ]


def _read_problem(answer: Mapping[str, Any]) -> str:
    """Why a script was not read, or "". One that is simply not there is no problem."""
    if "error" in answer:
        return web.clean(answer["error"])
    if answer["status"] in {404, 410}:
        return ""
    if answer["status"] != 200:
        return f"an answer with status {answer['status']}"
    if web.header(answer, "content-encoding") not in {"", "identity"}:
        return "a compressed answer"
    return "" if answer.get("whole") else "too large or too slow"


def _is_read(answer: Mapping[str, Any]) -> bool:
    return not _read_problem(answer) and answer["status"] == 200


def match_command(
    own: list[str], answers: Sequence[Mapping[str, Any]], others: list[str], rules: str
) -> list[str]:
    """The command that names the libraries of the saved scripts and removes the files.

    ``rules`` is the file with the library rules in the sandbox.
    """
    scripts = [
        {"url": url, "file": f"{_FOLDER}/{number}.js"}
        for number, (url, answer) in enumerate(zip(own, answers, strict=False))
        if _is_read(answer)
    ]
    scripts += [{"url": url} for url in others[:MAX_SCRIPTS]]
    job = json.dumps({"rules": rules, "scripts": scripts})
    return ["sh", "-c", f'node -e "$1" "$2"; rm -rf {_FOLDER}', "sh", _NODE, job]


def matched_scripts(
    own: list[str], answers: Sequence[Mapping[str, Any]], others: list[str]
) -> list[str]:
    """The addresses in the order :func:`match_command` hands them over."""
    read = [url for url, answer in zip(own, answers, strict=False) if _is_read(answer)]
    return [*read, *others[:MAX_SCRIPTS]]


def _advisory(entry: Mapping[str, Any]) -> str:
    names = entry.get("cve") or [entry.get("advisory") or entry.get("summary") or "no number"]
    return web.clean("/".join(sorted(str(name) for name in names)), 80)


def _fixed_in(entry: Mapping[str, Any]) -> str:
    """The first version without the flaw. The rules write ``1.999`` where there is none."""
    bound = web.clean(entry.get("below") or "", 40)
    return "" if ".999" in bound else bound


def version_key(version: str) -> list[tuple[int, int, str]]:
    """Orders versions like retire does: a text part, as in ``3.0.0-rc1``, comes first."""
    parts = re.split(r"[.\-+]", version)
    while parts and parts[-1] == "0":
        parts.pop()
    return [(1, int(p), "") if p.isdecimal() else (0, 0, p) for p in parts]


def at_least(version: str, bound: str) -> bool:
    ours, theirs = version_key(version), version_key(bound)
    length = max(len(ours), len(theirs))
    zero = [(1, 0, "")]
    return ours + zero * (length - len(ours)) >= theirs + zero * (length - len(theirs))


def _unread(found: Scripts, answers: Sequence[Mapping[str, Any]]) -> str:
    problems = [problem for answer in answers if (problem := _read_problem(answer))]
    if problems:
        return f"{len(problems)} of {len(answers)} scripts could not be read: {problems[0]}"
    if found.too_long:
        return f"the address of {found.too_long} scripts is too long"
    if len(found.own) > MAX_SCRIPTS or len(found.others) > MAX_SCRIPTS:
        return f"only the first {MAX_SCRIPTS} scripts were looked at"
    return ""


def evaluate_libraries(
    asset: str,
    page: Mapping[str, Any],
    found: Scripts,
    answers: Sequence[Mapping[str, Any]],
    output: str,
    rules: str,
) -> web.CheckResult:
    """``output`` is what :func:`match_command` printed, ``rules`` the state of the rules."""
    result = web.CheckResult(LIBRARIES, asset)
    if web.unusable(result, page):
        return result
    if not rules:
        result.status, result.reason = "skipped", "the sandbox image has no library rules"
        return result
    urls = matched_scripts(found.own, answers, found.others)
    try:
        matches = json.loads(output) if urls else []
        unclear = _judge_libraries(result, urls, matches)
    except (AttributeError, KeyError, TypeError, ValueError):
        return web.CheckResult(LIBRARIES, asset, status="failed", reason="no result of retire")
    result.data[RULES_KEY] = rules
    if not urls:
        result.observations["scripts"] = "none on the start page"
    reason = _unread(found, answers) or (not page.get("whole", True) and "a long page")
    if reason or unclear:
        result.status = "partial"
        result.reason = str(reason or f"{unclear} scripts could not be judged")
    return result


def _judge_libraries(result: web.CheckResult, urls: list[str], matches: Any) -> int:
    """Returns how many scripts retire could not judge."""
    versions: dict[str, set[str]] = {}
    known: dict[tuple[str, str], Sequence[Mapping[str, Any]]] = {}
    where: dict[tuple[str, str], str] = {}
    for url, found in zip(urls, matches, strict=True):
        for match in found or []:
            library = (web.clean(match["component"], 60), web.clean(match["version"], 40))
            versions.setdefault(library[0], set()).add(library[1])
            known[library] = match["vulnerabilities"]
            where.setdefault(library, web.without_query(url))
    for component, numbers in versions.items():
        result.observations[component] = ", ".join(sorted(numbers, key=version_key))
    for (component, version), entries in known.items():
        bounds = [_fixed_in(entry) for entry in entries]
        for entry, bound in zip(entries, bounds, strict=True):
            # The highest bound counts where two entries share a number.
            key = f"{component} {_advisory(entry)}"
            before = result.data.get(key, "")
            if not before or (bound and at_least(bound, before)):
                result.data[key] = bound or "-"
        if entries:
            listed = sorted({_advisory(entry) for entry in entries})
            more = f" and {len(listed) - 5} more" if len(listed) > 5 else ""
            ranks = [str(entry.get("severity") or "") for entry in entries]
            worst = next((name for name in _SEVERITIES if name in ranks), "unrated")
            fixed = f", fixed in {max(bounds, key=version_key)}" if all(bounds) else ""
            result.leads.append(
                f"{component} {version} has known flaws ({worst}): "
                f"{', '.join(listed[:5])}{more}{fixed}, loaded from {where[(component, version)]}"
            )
    return sum(found is None for found in matches)


def _map_name(url: str) -> str:
    return web.clean(_HASH.sub(".*", urlsplit(url).path[:300]))


def map_requests(own: list[str], answers: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """Where the source map of every script that was read should be, by its script.

    The answer names it, or it lies beside the script. "" stands for one inside the script.
    """
    maps: dict[str, str] = {}
    for url, answer in zip(own, answers, strict=False):
        if not _is_read(answer):
            continue
        named = web.header(answer, "sourcemap") or web.header(answer, "x-sourcemap")
        target = named or str(answer.get("map") or "")
        if target.startswith("data:"):
            maps[url] = ""
            continue
        try:
            address = urljoin(url, target) if target else f"{url.partition('?')[0]}.map"
            if _origin(address) == _origin(url) and len(address) <= _MAX_ADDRESS:
                maps[url] = address
        except ValueError:
            continue
    return maps


def _is_map(answer: Mapping[str, Any]) -> bool:
    text = str(answer["body"]).lstrip(")]}'\r\n\t ")
    return text.startswith("{") and _MAP_FIELD.search(text) is not None


def evaluate_maps(
    asset: str,
    page: Mapping[str, Any],
    found: Scripts,
    scripts: Sequence[Mapping[str, Any]],
    maps: Mapping[str, str],
    answers: Sequence[Mapping[str, Any]],
) -> web.CheckResult:
    """``answers`` belong to the addresses in ``maps`` that are not empty, in their order."""
    result = web.CheckResult(SOURCE_MAPS, asset)
    if web.unusable(result, page):
        return result
    remaining = iter(answers)
    seen: dict[str, str] = {}
    failed = 0
    for script, address in maps.items():
        name = _map_name(address or f"{script.partition('?')[0]}.map")
        if not address:
            state = "is inside the script"
        elif "error" in (answer := next(remaining)) or answer["status"] >= 500:
            failed += 1
            continue
        elif answer["status"] in {401, 403}:
            state = f"refused ({answer['status']})"
        elif answer["status"] == 200 and _is_map(answer):
            state = "is readable"
            if '"sourcesContent"' in str(answer["body"]):
                state = "is readable and contains the source code"
        elif answer["status"] in {200, 404, 410}:
            state = "not found"
        else:
            state = f"answers {answer['status']}"
        if name not in seen or state.startswith("is "):
            seen[name] = state
    result.observations |= seen
    result.leads += [
        f"{name}: source map {state}" for name, state in seen.items() if state.startswith("is ")
    ]
    if not found.own:
        result.observations["scripts"] = "none of its own on the start page"
    reason = f"{failed} of {len(answers)} source maps gave no answer" if failed else ""
    if reason := reason or _unread(found._replace(others=[]), scripts):
        result.status, result.reason = "partial", reason
    return result
