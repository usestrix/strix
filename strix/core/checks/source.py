"""Known flaws in dependencies (trivy) and secrets (gitleaks) in source code.

No finding: whether the application uses the flawed part, and whether a secret is real,
is for an agent to confirm. The value of a secret never reaches this computer.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import TYPE_CHECKING, Any

from strix.core.checks.source_probe import DATABASE_FOLDER, RESULTS_FOLDER, SOURCE_PROBE_PATH
from strix.core.checks.web import CheckResult, CheckSpec, clean


if TYPE_CHECKING:
    from collections.abc import Mapping


DEPENDENCIES = CheckSpec("AO-SRC-DEPS", "WSTG-CONF-01", "known flaws in dependencies")
SECRETS = CheckSpec("AO-SRC-SECRETS", "WSTG-INFO-05", "secrets in the source code")
SOURCE_CHECKS = (DEPENDENCIES, SECRETS)
PREFIX = "source:"
# What a result was measured with, beside the problems themselves.
STATE, RANGE, NOW = "= state", "= range", "= now "
NO_PACKAGE, NO_FILE = "-", "no file"
UNKNOWN = "unknown"

_NAME = re.compile(r"[A-Za-z0-9._-]{1,200}")
_SECONDS = {"quick": 300, "standard": 600, "deep": 900}
_HISTORY_SECONDS = 600
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
_MAX_LEADS = 18
_MAX_ITEMS = 5000
_MAX_NAMED = 5
# Matches anything that looks random, so it is wrong more often than the others.
_VAGUE = "generic-api-key"


def is_source(asset: Any) -> bool:
    return isinstance(asset, str) and bool(
        asset.startswith(PREFIX) and _NAME.fullmatch(asset.removeprefix(PREFIX))
    )


def folders(targets: Any) -> list[str]:
    """The folders below /workspace that hold the source code given as a target."""
    found: dict[str, None] = {}
    for target in targets if isinstance(targets, list) else []:
        if isinstance(target, dict) and target.get("type") in {"local_code", "repository"}:
            name = str((target.get("details") or {}).get("workspace_subdir") or "")
            if _NAME.fullmatch(name) and name.strip("."):
                found[name] = None
    return list(found)


def command_for(
    spec: CheckSpec, name: str, mode: str, rules: str, *, history: bool
) -> tuple[list[str], int]:
    kind = "dependencies" if spec == DEPENDENCIES else "secrets"
    # The history needs its time in a quick scan too.
    seconds = max(_SECONDS[mode], _HISTORY_SECONDS if history else 0)
    database = f"{rules}/trivy/db.tar.gz"
    argv = [
        "python3",
        SOURCE_PROBE_PATH,
        kind,
        f"/workspace/{name}",
        str(seconds),
        "yes" if history else "no",
    ]
    return [*argv, database, DATABASE_FOLDER, _result_path(kind, name)], seconds + 30


def _result_path(kind: str, name: str) -> str:
    return f"{RESULTS_FOLDER}/{name}-{kind}.json"


def _short(text: str, limit: int = 100) -> str:
    """``text`` as part of a key: the same after storing it, and never two alike."""
    line = clean(text, 10_000)
    if len(line) <= limit:
        return line
    return f"{line[:limit]}~{hashlib.sha256(line.encode()).hexdigest()[:10]}"


def _read(spec: CheckSpec, asset: str, output: str) -> tuple[CheckResult, dict[str, Any]]:
    result = CheckResult(spec, asset)
    try:
        found = json.loads(output)
    except ValueError:
        found = None
    if not isinstance(found, dict):
        result.status, result.reason = "failed", "no result in time"
        return result, {}
    for status, name in (("skipped", "skipped"), ("failed", "error")):
        if reason := found.get(name):
            result.status, result.reason = status, clean(reason)
            return result, {}
    return result, found


def evaluate_dependencies(
    asset: str, output: str, earlier: CheckResult | None = None
) -> tuple[CheckResult, dict[str, Any]]:
    """The result, and all packages per lock file."""
    result, found = _read(DEPENDENCIES, asset, output)
    if not found:
        return result, {}
    files, hits, unread = found["files"], found["hits"], found["unread"]
    result.data[STATE] = clean(found["state"])
    result.observations["database of"] = clean(found["state"])[:10]
    count = sum(len(entry["packages"]) for entry in files.values())
    if not count and not unread:
        result.status, result.reason = "not_applicable", "no file names a dependency"
        return result, files
    result.observations["packages"] = f"{count} in {len(files)} files, without development ones"
    by_package: dict[tuple[str, str], list[dict[str, str]]] = {}
    for hit in hits:
        by_package.setdefault((hit["package"], hit["file"]), []).append(hit)
    for (package, file), flaws in by_package.items():
        # All that are installed: a re-test asks whether anything about them changed.
        installed = files.get(file, {}).get("packages", {}).get(package, [])
        versions = ", ".join(sorted(installed)) or UNKNOWN
        for flaw in flaws:
            fixed = f", fixed in {flaw['fixed']}" if flaw["fixed"] else ", no fix yet"
            text = f"{clean(versions)} ({clean(flaw['severity'])}{clean(fixed)})"
            result.data[f"{_place(package, file)} {clean(flaw['id'], 40)}"] = text
    ranked = sorted(by_package.items(), key=lambda entry: (_rank(entry[1]), entry[0]))
    result.leads = [_package_lead(*place, flaws) for place, flaws in ranked[:_MAX_LEADS]]
    if hits:
        flaws_seen = {(hit["package"], hit["file"], hit["id"]) for hit in hits}
        result.observations["known flaws"] = f"{len(flaws_seen)} in {len(by_package)} packages"
        result.observations["full list"] = _result_path("dependencies", _folder(asset))
    if unread:
        listed = ", ".join(clean(path) for path in unread[:_MAX_NAMED])
        more = f" and {len(unread) - _MAX_NAMED} more" if len(unread) > _MAX_NAMED else ""
        result.leads.append(f"versions unknown, no lock file for: {listed}{more}")
    if not count:
        result.status, result.reason = "partial", "no lock file names the versions"
    if found["cut"] or len(result.data) > _MAX_ITEMS:
        result.status, result.reason = "partial", "too much to list all of it"
        result.data = dict(list(result.data.items())[:_MAX_ITEMS])
    result.data |= _versions_now(earlier, files)
    return result, files


def _folder(asset: str) -> str:
    return asset.removeprefix(PREFIX)


def _place(package: str, file: str) -> str:
    return _short(f"{package} in {file}")


def _rank(flaws: list[dict[str, str]]) -> int:
    known = [flaw["severity"] for flaw in flaws if flaw["severity"] in _SEVERITIES]
    return min((_SEVERITIES.index(severity) for severity in known), default=len(_SEVERITIES))


def _package_lead(package: str, file: str, flaws: list[dict[str, str]]) -> str:
    worst = sorted(flaws, key=lambda flaw: (_rank([flaw]), flaw["id"]))
    names = list(dict.fromkeys(flaw["id"] for flaw in worst))
    more = f" and {len(names) - 2} more" if len(names) > 2 else ""
    versions = ", ".join(sorted({flaw["version"] for flaw in flaws}))
    text = f"{worst[0]['severity'].lower()}: {package} {versions} in {file}"
    return clean(f"{text}, {', '.join(names[:2])}{more}", 300)


def _versions_now(earlier: CheckResult | None, files: Mapping[str, Any]) -> dict[str, str]:
    """What became of the packages that had a known flaw in the earlier scan."""
    places = {
        _place(package, file): ", ".join(sorted(versions)) or UNKNOWN
        for file, entry in files.items()
        for package, versions in entry["packages"].items()
    }
    read = {_short(file) for file, entry in files.items() if entry["packages"]}
    now: dict[str, str] = {}
    for place in {name.rpartition(" ")[0] for name in problems(earlier)}:
        file = place.partition(" in ")[2]
        # A shortened name does not say any more which file it was.
        gone = NO_PACKAGE if file in read else NO_FILE
        now[f"{NOW}{place}"] = clean(places.get(place, gone))
    return now


def evaluate_secrets(asset: str, output: str) -> CheckResult:
    result, found = _read(SECRETS, asset, output)
    if not found:
        return result
    history = found["history"]
    result.data[STATE] = f"gitleaks {clean(found['state'], 40)}"
    result.data[RANGE] = "files and history" if history in {"read", "shallow"} else "files"
    result.observations["looked at"] = result.data[RANGE]
    if history == "shallow":
        result.status, result.reason = "partial", "only a part of the git history is there"
    if history == "unreadable" or found["cut"]:
        result.status = "partial"
        result.reason = "the git history is not readable" if history == "unreadable" else "too many"
    places: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for hit in found["hits"]:
        places.setdefault((hit["rule"], hit["file"]), []).append(hit)
    for (rule, file), hits in places.items():
        result.data[f"{clean(rule, 40)} in {_short(file)}"] = _where(hits)
    if len(places) > _MAX_ITEMS:
        result.status, result.reason = "partial", "too many"
        result.data = dict(list(result.data.items())[:_MAX_ITEMS])
    # In the files before only in the history, a known form before anything random.
    ranked = sorted(
        places.items(),
        key=lambda entry: (entry[0][0] == _VAGUE, all(h["commit"] for h in entry[1]), entry[0]),
    )
    for (rule, file), hits in ranked[:_MAX_LEADS]:
        result.leads.append(clean(f"{rule} in {file}, {_where(hits)}", 300))
    if places:
        result.observations["places"] = str(len(places))
        result.observations["full list"] = _result_path("secrets", _folder(asset))
    return result


def _where(hits: list[dict[str, Any]]) -> str:
    here = sorted({int(hit["line"]) for hit in hits if not hit["commit"]})
    if here:
        more = " and more" if len(here) > _MAX_NAMED else ""
        return f"line {', '.join(map(str, here[:_MAX_NAMED]))}{more}"
    return f"only in the history, commit {clean(hits[0]['commit'], 20)}"


def problems(result: CheckResult | None) -> dict[str, str]:
    """The problems in the data of ``result``, each with its description."""
    data = result.data if result else {}
    return {name: text for name, text in data.items() if not name.startswith("= ")}
