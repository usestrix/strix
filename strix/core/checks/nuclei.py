"""The fixed set of nuclei templates: which ones run, how, and what their output means.

The lists per mode belong to one release of the templates, which ships with the sandbox
image. A hit is always for an agent to confirm. nuclei reports every template (``-ms``),
so "no hit" can be told from "did not run".
"""

from __future__ import annotations

import functools
import json
import math
import re
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from strix.core.checks import web


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping

NUCLEI = web.CheckSpec("AO-NUCLEI", "WSTG-CONF-01", "known flaws and exposures")
HIT, NO_HIT, UNKNOWN = "hit", "no", "?"
_LEVELS = ("quick", "standard", "deep")
_BATCH = 50
# For all batches together. What did not run by then counts as not run.
_BUDGET = {"quick": 120, "standard": 600, "deep": 1800}
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_BLOCKED = frozenset({401, 403, 429})


@functools.cache
def _lists() -> dict[str, Any]:
    path = Path(__file__).with_name("nuclei_templates.json")
    document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return document


def templates_for(level: str) -> dict[str, dict[str, Any]]:
    """The templates of ``level``. Every level holds those of the smaller ones."""
    levels = _LEVELS[: _LEVELS.index(level) + 1]
    return {name: entry for part in levels for name, entry in _lists()[part].items()}


def version() -> str:
    return str(_lists()["version"])


def rules_date() -> str:
    """The day of the rules in the sandbox image, like ``2026-12-23``."""
    return str(_lists()["date"])


def _command(url: str, paths: list[str], pause: float, *, proxy: bool) -> list[str]:
    rate, seconds = (int(1 / pause), 1) if pause <= 1 else (1, math.ceil(pause))
    options = "-ms -jsonl -or -ot -silent -duc -ni -dr -dut -nh -no-stdin -retries 0 -bs 1 -c 2"
    return [
        *("nuclei", "-u", url, "-t", ",".join(paths)),
        *options.split(),
        *("-rl", str(rate), "-rld", f"{seconds}s"),
        *(("-proxy", "http://127.0.0.1:48080") if proxy else ()),
    ]


def read_output(output: str, wanted: Mapping[str, Any]) -> dict[str, tuple[str, str, str]]:
    """``(state, severity and name, path)`` of every template of ``wanted`` that reported."""
    seen: dict[str, tuple[str, str, str]] = {}
    for line in output.splitlines():
        try:
            entry = json.loads(line)
            name, info = entry["template-id"], entry["info"]
            hit, error = entry["matcher-status"] is True, entry.get("error")
            title = f"{info['severity']}: {web.clean(info['name'], 90)}"
            parts = urlsplit(str(entry.get("matched-at") or ""))
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
        if name not in wanted or info["severity"] not in {*_SEVERITIES, "unknown"}:
            continue
        if seen.get(name, ("",))[0] == HIT:
            continue
        if hit:
            # Without the query and without what was found: both can hold a secret.
            seen[name] = (HIT, title, web.clean(parts.path or "/"))
        elif error or seen.get(name, ("",))[0] == UNKNOWN:
            seen[name] = (UNKNOWN, "", "")
        else:
            seen[name] = (NO_HIT, "", "")
    return seen


def _result(
    asset: str, wanted: Mapping[str, Any], seen: Mapping[str, tuple[str, str, str]], reason: str
) -> web.CheckResult:
    result = web.CheckResult(NUCLEI, asset)
    for name, entry in wanted.items():
        state, title, path = seen.get(name, (UNKNOWN, "", ""))
        mark = str(entry["sha256"])[:12]
        result.data[name] = f"{state} {mark} {path}".rstrip()
        if state == HIT:
            severity, _, text = title.partition(": ")
            result.leads.append(f"{severity}: {name} at {path} ({text})")
    missing = sum(1 for name in wanted if seen.get(name, (UNKNOWN,))[0] == UNKNOWN)
    hits = len(result.leads)
    result.observations["templates"] = f"{len(wanted)} chosen, {missing} without a result"
    result.observations["hits"] = str(hits)
    if missing:
        result.status = "failed" if missing == len(wanted) else "partial"
        result.reason = reason or f"{missing} of {len(wanted)} templates gave no result"
    return result


def name_in(lead: str) -> str:
    """The template in a lead like ``high: CVE-2021-1 at /path (name)``."""
    return lead.partition(": ")[2].partition(" ")[0]


def state_of(result: web.CheckResult | None, name: str) -> tuple[str, str]:
    """``(state, mark)`` of a template. The mark changes with the template."""
    parts = (result.data.get(name, "") if result else "").split(" ")
    return (parts[0], parts[1]) if len(parts) > 1 else (UNKNOWN, "")


async def run(
    asset: str,
    level: str,
    *,
    execute: Callable[[list[str], int], Awaitable[tuple[str, int]]],
    fetch: Callable[[list[dict[str, Any]]], Awaitable[list[dict[str, Any]]]],
    pause: float,
    proxy: bool,
    folder: str,
    newer: Mapping[str, dict[str, Any]] | None = None,
    earlier: web.CheckResult | None = None,
) -> web.CheckResult:
    """Run the templates of ``level`` in small parts and stop as soon as the target blocks.

    They are in ``folder`` of the sandbox. ``newer`` describes those of a newer release.
    """
    wanted = templates_for(level)
    left_out = 0
    if newer is not None:
        left_out = sum(1 for name in wanted if name not in newer)
        wanted = {name: newer[name] for name in wanted if name in newer}
    names = list(wanted)
    seen: dict[str, tuple[str, str, str]] = {}
    end = time.monotonic() + _BUDGET[level]
    first = await _start_page(asset, fetch)
    if 300 <= first.get("status", 0) < 400:
        # Every template would only see the way to another place.
        reason = "the start page leads elsewhere"
        return web.CheckResult(NUCLEI, asset, status="not_applicable", reason=reason)
    reason = _blocked(first, first)
    for start in range(0, len(names), _BATCH):
        if reason:
            break
        if time.monotonic() > end:
            reason = "time limit reached"
            break
        part = names[start : start + _BATCH]
        requests = sum(int(wanted[name]["requests"]) for name in part)
        paths = [f"{folder}/{wanted[name]['path']}" for name in part]
        command = _command(f"{asset}/", paths, pause, proxy=proxy)
        # Stopped inside the sandbox: what was reported until then still counts.
        seconds = 60 + math.ceil(requests * max(pause, 0.1) * 2)
        limited = ["timeout", "-k", "5", str(seconds), *command]
        output, _code = await execute(limited, seconds + 15)
        found = read_output(output, wanted)
        # nuclei says nothing about a block. Its "no hit" counts only if the target still
        # answers like before.
        reason = _blocked(await _start_page(asset, fetch), first)
        if not found:
            reason = reason or "nuclei gave no result"
        seen |= {name: state for name, state in found.items() if state[0] == HIT or not reason}
    if earlier is not None and not reason:
        await _look_again(asset, earlier, seen, fetch)
    result = _result(asset, wanted, seen, reason)
    if left_out:
        result.observations["left out"] = f"{left_out}, not in the newest release or changed"
        if result.status == "done":
            result.status = "partial"
            result.reason = f"{left_out} templates are missing in the newest rules"
    return result


async def _start_page(
    asset: str, fetch: Callable[[list[dict[str, Any]]], Awaitable[list[dict[str, Any]]]]
) -> dict[str, Any]:
    answers = await fetch([{"url": f"{asset}/", "follow": True}])
    return answers[0] if answers else {"error": "no answer in time"}


def _blocked(now: Mapping[str, Any], first: Mapping[str, Any]) -> str:
    if "error" in now:
        return web.clean(now["error"])
    status = now["status"]
    if status in _BLOCKED or status >= 500 or status != first.get("status"):
        return f"the target answers {status}"
    return ""


async def _look_again(
    asset: str,
    earlier: web.CheckResult,
    seen: dict[str, tuple[str, str, str]],
    fetch: Callable[[list[dict[str, Any]]], Awaitable[list[dict[str, Any]]]],
) -> None:
    """Take "no hit" back where the address of the earlier hit gives no clear answer now."""
    before = {name: value.split(" ", 2) for name, value in earlier.data.items()}
    gone = [
        (name, parts[2])
        for name, parts in before.items()
        if len(parts) == 3 and parts[0] == HIT and re.fullmatch(r"/[^?#]*", parts[2])
        if seen.get(name, ("",))[0] == NO_HIT
    ]
    if not gone:
        return
    answers = await fetch([{"url": f"{asset}{path}"} for _name, path in gone])
    for (name, _path), answer in zip(gone, answers or [{}] * len(gone), strict=True):
        if answer.get("status") not in {200, 401, 403, 404, 410}:
            seen[name] = (UNKNOWN, "", "")
