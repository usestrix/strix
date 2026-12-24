"""Compare the fixed checks of a re-test with those of the earlier scan.

Pure functions. "fixed" needs proof: the new check ran to its end and saw that the
problem is gone. Everything else is said as what it is, up to "not compared".
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from strix.core.checks import nuclei, paths, ports, scripts, source, tls, web
from strix.core.checks.findings import REPORTER, TEMPLATES
from strix.core.checks.levels import PRESETS, stored_levels


if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from pathlib import Path

    from strix.core.checks.web import CheckResult


logger = logging.getLogger(__name__)

CHECKS_FILENAME = "checks.json"
FINISHED = frozenset({"done", "not_applicable"})
SPECS = {
    spec.id: spec
    for spec in (
        *web.WEB_CHECKS,
        *scripts.SCRIPT_CHECKS,
        *source.SOURCE_CHECKS,
        nuclei.NUCLEI,
        paths.PATHS,
        ports.PORTS,
        tls.TLS,
    )
}
# These note for every address or file whether the problem is there.
_BY_NAME = {web.FILES.id, web.ERRORS.id, web.GRAPHQL.id, scripts.SOURCE_MAPS.id}
_OF_SOURCE = {spec.id for spec in source.SOURCE_CHECKS}
_ABSENT = ("not found", "refused", "no details")
_MAX_FILE = 5_000_000
_MAX_RESULTS = 1000
# For a local target these are for an agent to confirm; each needs its own measurement.
_CERTIFICATE_LEADS = {
    "the certificate has expired": "expired",
    "the certificate is for another host name": "cert_trust",
    "the certificate chain is not trusted": "cert_chain_of_trust",
}
_ORIGIN = re.compile(r"https?://[^\s/?#@<>`]{1,300}")


def _is_plain(fact: str) -> bool:
    return fact.isprintable() and len(fact) < 400 and not set(fact) & set("<>`")


def stored_result(entry: Any) -> CheckResult | None:
    """A result of ``checks.json``. The file may be damaged or come from someone else."""
    try:
        findings = {
            name: [str(fact) for fact in entry["findings"][name]]
            for name in TEMPLATES
            if name in entry["findings"]
        }
        result = web.CheckResult(
            SPECS[entry["id"]],
            entry["asset"],
            status=entry["status"],
            reason=web.clean(entry["reason"], 400),
            observations={
                web.clean(name): web.clean(value, 400)
                for name, value in entry["observations"].items()
            },
            leads=[web.clean(lead, 400) for lead in entry["leads"]],
            findings=findings,
            data={
                web.clean(name): web.clean(value, 400)
                for name, value in (entry.get("data") or {}).items()
            },
        )
        # Every fact names the origin or its HTTP side first.
        starts = (result.asset, "http://" + result.asset.partition("://")[2])
        facts = [fact for listed in findings.values() for fact in listed]
        good = all(fact.startswith(starts) and _is_plain(fact) for fact in facts)
    except (AttributeError, KeyError, TypeError, ValueError):
        return None
    return result if good and result.status in {*FINISHED, "failed", "partial", "skipped"} else None


@dataclass(frozen=True)
class Item:
    """One problem a check saw. ``key`` stays the same while the problem does."""

    asset: str
    check: str
    key: str
    text: str
    # The template that proves it, or "" when an agent has to confirm it.
    proven: str = ""


def _advisories(result: CheckResult) -> dict[str, str]:
    return {name: bound for name, bound in result.data.items() if name != scripts.RULES_KEY}


def items_of(result: CheckResult) -> list[Item]:
    """The problems of one result, each on its own."""
    asset, check = result.asset, result.spec.id
    items = [
        # The status in the text of plain_http can change while the problem stays.
        Item(
            asset,
            check,
            name if name == "plain_http" else fact,
            f"{fact} (missing)" if name == "headers" else fact,
            name,
        )
        for name, facts in result.findings.items()
        for fact in facts
    ]
    of_source = source.problems(result) if check in _OF_SOURCE else {}
    items += [Item(asset, check, name, f"{name}: {text}") for name, text in of_source.items()]
    pages = paths.open_paths(result) if check == paths.PATHS.id else {}
    items += [
        Item(asset, check, path, f"{path} answers {status}") for path, status in pages.items()
    ]
    if check == web.COOKIES.id:
        for cookie, seen in result.observations.items():
            items += [
                Item(asset, check, f"{cookie} {flag}", f"cookie {cookie} is set without {flag}")
                for flag in seen.removeprefix("without ").split(", ")
                if seen.startswith("without ")
            ]
    elif check == web.CORS.id:
        for origin, seen in result.observations.items():
            if seen.startswith("allowed "):
                items.append(Item(asset, check, origin, f"{origin} is allowed"))
            if seen == "allowed with credentials":
                text = f"{origin} is allowed with credentials"
                items.append(Item(asset, check, f"{origin} credentials", text))
    elif check == scripts.LIBRARIES.id:
        for name, bound in _advisories(result).items():
            library, _, advisory = name.partition(" ")
            text = f"{library} {result.observations.get(library, '')}: {advisory}"
            fixed = f", fixed in {bound}" if bound != "-" else ""
            items.append(Item(asset, check, name, text + fixed))
    elif check == nuclei.NUCLEI.id:
        items += [Item(asset, check, nuclei.name_in(lead), lead) for lead in result.leads]
    elif check == ports.PORTS.id:
        for port in map("{}/tcp".format, ports.open_ports(result)):
            service = result.observations.get(port, "open")
            text = f"port {port} is open" + (f" ({service})" if service != "open" else "")
            items.append(Item(asset, check, port, text))
    elif check in {*_BY_NAME, tls.TLS.id}:
        # The text after the name varies between versions of the tool.
        items += [Item(asset, check, lead.partition(": ")[0], lead) for lead in result.leads]
    return items


def _plain_http_now(http: str) -> tuple[str, str]:
    if http == "redirects to HTTPS":
        return "fixed", ""
    if http == "not reachable":
        return "gone", "port 80 does not answer any more"
    return "not_compared", http or "no answer over HTTP"


def _tls_measured(item: Item, seen: Mapping[str, str]) -> bool:
    if item.proven == "old_tls":
        name = next((n for n, label in tls.OLD.items() if item.key.endswith(f": {label}")), "")
        return seen.get(name) == "not offered"
    if item.proven == "certificate":
        return {"expired", "cert_trust"} <= set(seen)
    if item.key in _CERTIFICATE_LEADS:
        return _CERTIFICATE_LEADS[item.key] in seen
    # testssl notes what it could not test.
    return item.key not in seen


def _seen_without(item: Item, now: CheckResult) -> tuple[str, str]:
    """What it means that a finished check does not show ``item`` any more."""
    seen = now.observations
    gone = ""
    if item.check == web.PLAIN_HTTP.id:
        return _plain_http_now(seen.get("http", ""))
    if item.check == web.COOKIES.id:
        measured = item.key.rpartition(" ")[0] in seen
        gone = "the cookie is not set any more"
    elif item.check == web.HEADERS.id:
        measured = item.key.rpartition(": ")[2] in seen
        gone = "the start page is no HTML page any more"
    elif item.check == tls.TLS.id:
        measured = _tls_measured(item, seen)
    elif item.check == web.CORS.id:
        origin = item.key.removesuffix(" credentials")
        if origin == item.key and seen.get(origin, "").startswith("any origin"):
            return "not_compared", "every origin is allowed now, without credentials"
        measured = origin in seen
    else:
        measured = seen.get(item.key, "").startswith(_ABSENT)
    if measured:
        return "fixed", ""
    return ("gone", gone) if gone else ("not_compared", "it was not measured this time")


def _library_without(item: Item, old: CheckResult, new: CheckResult) -> tuple[str, str]:
    """A flaw is fixed by a version that has the fix, whatever the state of the rules."""
    if reason := _incomplete(new):
        return "not_compared", reason
    versions = new.observations.get(item.key.partition(" ")[0], "")
    same_rules = old.data.get(scripts.RULES_KEY) == new.data.get(scripts.RULES_KEY)
    if not versions and same_rules:
        return "gone", "the library is not recognized on the start page any more"
    bound = old.data[item.key]
    has_fix = (
        versions and bound != "-" and all(scripts.at_least(v, bound) for v in versions.split(", "))
    )
    if has_fix or same_rules:
        return "fixed", ""
    return "not_compared", "the library rules changed"


def _library(
    item: Item, old: CheckResult | None, new: CheckResult | None, *, is_new: bool
) -> tuple[str, str]:
    if old is None or new is None or (is_new and old.status != "done"):
        return "not_compared", _incomplete(old) or _incomplete(new)
    if not is_new:
        return _library_without(item, old, new)
    library = item.key.partition(" ")[0]
    same = old.observations.get(library) == new.observations.get(library)
    if same and old.data.get(scripts.RULES_KEY) != new.data.get(scripts.RULES_KEY):
        return "not_compared", "the library rules changed"
    return "new", ""


def _template(
    item: Item, old: CheckResult | None, new: CheckResult | None, *, is_new: bool
) -> tuple[str, str]:
    (before, mark), (now, mark_now) = (nuclei.state_of(r, item.key) for r in (old, new))
    if nuclei.UNKNOWN in {before, now}:
        return "not_compared", "the template gave no result in one of the scans"
    if mark != mark_now:
        return "not_compared", "the template changed"
    return ("new" if is_new else "fixed"), ""


def _port(
    item: Item, old: CheckResult | None, new: CheckResult | None, *, is_new: bool
) -> tuple[str, str]:
    if old is None or new is None or _incomplete(new) or (is_new and old.status != "done"):
        return "not_compared", _incomplete(new) or _incomplete(old)
    if old.data.get(ports.ADDRESS) != new.data.get(ports.ADDRESS):
        return "not_compared", "another address of the host answered"
    if ports.WEBSITE in {old.data.get(item.key), new.data.get(item.key)}:
        # Open both times. Only the targets of the scan changed.
        return "unchanged", ""
    if is_new:
        known = ports.covers(old.data, new.data)
        reason = "the earlier scan did not ask for the same ports"
        return ("new", "") if known else ("not_compared", reason)
    return {
        None: ("not_compared", "it was not measured this time"),
        ports.CLOSED: ("fixed", ""),
    }.get(new.data.get(item.key), ("gone", "the port gives no answer any more"))


def _dependency(
    item: Item, old: CheckResult | None, new: CheckResult | None, *, is_new: bool
) -> tuple[str, str]:
    """trivy judges the versions. It is believed when it knew at least as much as before."""
    if old is None or new is None or _incomplete(new) or (is_new and old.status != "done"):
        return "not_compared", _incomplete(new) or _incomplete(old)
    known, knows = old.data.get(source.STATE, ""), new.data.get(source.STATE, "")
    if is_new:
        changed = "the database of known flaws changed"
        return ("new", "") if known == knows else ("not_compared", changed)
    place = item.key.rpartition(" ")[0]
    now = new.data.get(f"{source.NOW}{place}", source.NO_FILE)
    status, reason = "not_compared", "the database of known flaws changed"
    if now == source.NO_FILE:
        reason = "its lock file was not read this time"
    elif now == source.NO_PACKAGE and place.endswith("requirements.txt"):
        reason = "no fixed version of it is named any more"
    elif now == source.NO_PACKAGE:
        status, reason = "gone", "the package is not in the lock file any more"
    elif source.UNKNOWN in now.split(", "):
        reason = "its version is not readable"
    elif knows == known or (knows > known and not item.text.startswith(f"{item.key}: {now} (")):
        status, reason = "fixed", ""
    return status, reason


def _secret(
    _item: Item, old: CheckResult | None, new: CheckResult | None, *, is_new: bool
) -> tuple[str, str]:
    """Never "fixed": a secret that was removed still works until somebody revokes it."""
    if old is None or new is None or _incomplete(new) or (is_new and old.status != "done"):
        return "not_compared", _incomplete(new) or _incomplete(old)
    if any(old.data.get(name) != new.data.get(name) for name in (source.STATE, source.RANGE)):
        return "not_compared", "gitleaks looked at something else or in another version"
    if is_new:
        return "new", ""
    return "gone", "not there any more, whether it was revoked is not known"


def _path(
    item: Item, old: CheckResult | None, new: CheckResult | None, *, is_new: bool
) -> tuple[str, str]:
    if old is None or new is None:
        return "not_compared", "the check did not run in one of the scans"
    now = new.data.get(f"{paths.NOW}{item.key}", "")
    status, reason = "not_compared", f"it answers {now} now" if now else "not measured this time"
    if is_new and (old.status != "done" or old.data.get(paths.LIST) != new.data.get(paths.LIST)):
        reason = "the earlier scan did not ask for the same names"
    elif is_new and paths.was_there(item.key, old, new):
        reason = "the earlier scan had it among many with the same answer"
    elif is_new:
        status, reason = "new", ""
    elif now == paths.NOTHING:
        status, reason = "gone", "nothing is there any more"
    elif now in {"401", "403"}:
        status = "gone"
    return status, reason


# These carry what they were measured with along, one by one.
_BY_RULES = {
    scripts.LIBRARIES.id: _library,
    nuclei.NUCLEI.id: _template,
    ports.PORTS.id: _port,
    paths.PATHS.id: _path,
    source.DEPENDENCIES.id: _dependency,
    source.SECRETS.id: _secret,
}


def _tls_settings(settings: Mapping[str, Any]) -> tuple[Any, ...]:
    level = stored_levels(settings)["tls"]
    return level, settings.get("image"), settings.get("rate_limited")


def _depends_on_settings(item: Item) -> bool:
    return item.check == tls.TLS.id and not item.proven


def _other_page(old: CheckResult, new: CheckResult) -> str:
    """Whether an error page answers now that did not answer in the earlier scan."""
    answer = new.observations.get(web.START_PAGE, "")
    if answer == old.observations.get(web.START_PAGE, ""):
        return ""
    return answer and f"the start page {answer} now"


def _incomplete(result: CheckResult | None) -> str:
    """Why ``result`` cannot prove that something is absent, or ""."""
    if result is None:
        return "the check did not run for this address"
    if result.status != "done":
        return result.reason or f"the check is {result.status}"
    return ""


def compare(
    earlier: Mapping[str, Any], now: Iterable[CheckResult], settings: Mapping[str, Any]
) -> list[dict[str, str]]:
    """One row per problem of either scan, in a fixed order."""
    old = {(result.asset, result.spec.id): result for result in _results(earlier)}
    new = {(result.asset, result.spec.id): result for result in now}
    rules = earlier.get("rules") or {}
    same_settings = _tls_settings(earlier["settings"]) == _tls_settings(settings)

    def differs(item: Item) -> str:
        if rules.get(item.check) != SPECS[item.check].rules:
            return "the rules of the check changed"
        if _depends_on_settings(item) and not same_settings:
            return "testssl ran with other settings or in another version"
        return ""

    rows: list[dict[str, str]] = []
    for place in sorted({*old, *new}):
        before = {item.key: item for item in items_of(old[place])} if place in old else {}
        after = {item.key: item for item in items_of(new[place])} if place in new else {}
        for key in sorted({*before, *after}):
            item = after.get(key) or before[key]
            if key in before and key in after:
                status, reason = "unchanged", ""
            elif judge := _BY_RULES.get(item.check):
                status, reason = judge(item, old.get(place), new.get(place), is_new=key in after)
            elif key in after:
                reason = _incomplete(old.get(place)) or differs(item)
                status = "not_compared" if reason else "new"
                reason = reason and f"found now, but not comparable with the earlier scan: {reason}"
            elif reason := (
                _incomplete(new.get(place)) or differs(item) or _other_page(old[place], new[place])
            ):
                status = "not_compared"
            else:
                status, reason = _seen_without(item, new[place])
            rows.append(
                {
                    "asset": item.asset,
                    "check": SPECS[item.check].name,
                    "check_id": item.check,
                    "item": item.text,
                    "status": status,
                    "reason": reason,
                    "proven": item.proven,
                    "seen": "yes" if key in after else "no",
                }
            )
    return rows


def _results(earlier: Mapping[str, Any]) -> list[CheckResult]:
    results = (stored_result(entry) for entry in earlier.get("checks") or [])
    return [result for result in results if result is not None]


def _history(finding: Mapping[str, Any]) -> list[Any]:
    history = finding.get("update_history") or []
    # Anything but a list is damaged, so the finding does not count as untouched.
    return history if isinstance(history, list) else [None]


def _own_reports(filed: Any, findings: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    """Template name -> earlier finding, where nobody but the checks worked on it."""
    own = {
        str(finding.get("id"))
        for finding in findings
        if finding.get("agent_name") == REPORTER
        and all(
            isinstance(entry, dict) and entry.get("agent_name") == REPORTER
            for entry in _history(finding)
        )
    }
    reports = {
        name: str(known.get("report_id"))
        for name, known in (filed.items() if isinstance(filed, dict) else ())
        if name in TEMPLATES and isinstance(known, dict)
    }
    return {name: report for name, report in reports.items() if report in own}


def _is_asset(asset: Any) -> bool:
    if source.is_source(asset):
        return True
    if not isinstance(asset, str) or not _ORIGIN.fullmatch(asset) or not asset.isprintable():
        return False
    try:
        return bool(urlsplit(asset).hostname)
    except ValueError:
        return False


def rule_sets(stored: Any) -> dict[str, str]:
    """The state of the rules, from the sandbox or from ``checks.json``."""
    return {
        web.clean(name, 40): web.clean(value, 80)
        for name, value in (stored if isinstance(stored, dict) else {}).items()
    }


def read_earlier(run_dir: Path, findings: list[dict[str, Any]]) -> dict[str, Any] | None:
    """What the fixed checks of the scan in ``run_dir`` found, or None without them."""
    path = run_dir / CHECKS_FILENAME
    try:
        if path.is_symlink() or path.stat().st_size > _MAX_FILE:
            return None
        document = json.loads(path.read_text(encoding="utf-8"))
        settings, entries = document["settings"], document["checks"]
        mode, image, levels = settings["mode"], settings["image"], stored_levels(settings)
        results = [stored_result(entry) for entry in entries[:_MAX_RESULTS]]
        numbers = {entry["id"]: entry.get("rules", 1) for entry in entries if entry["id"] in SPECS}
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        logger.warning("%s is not readable: the re-test runs without the fixed checks", path)
        return None
    good = [result for result in results if result is not None and _is_asset(result.asset)]
    if mode not in PRESETS or not good:
        return None
    return {
        "settings": {
            "mode": mode,
            "image": web.clean(image),
            "rate_limited": settings.get("rate_limited") is True,
            "levels": levels,
        },
        "rules": numbers,
        "rule_sets": rule_sets(document.get("rule_sets")),
        "checks": [result.to_json() for result in good],
        "reports": _own_reports(document.get("filed"), findings),
    }
