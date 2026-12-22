"""Score a Strix run against bench_shop's ground truth.

``python -m benchmarks.bench_shop.scorer amberowl_runs/<run>`` prints JSON.

A finding is credited with a seeded bug when one of its locations (its own
method and endpoint, or a merged ``affected_locations`` entry) matches the
bug's method and path pattern. Credit is by location, not by wording, so
``multi_credit`` flags findings that collect more than two bugs.

A finding that only hits decoys is a false positive, unless it is linked into
a recorded attack chain together with a seeded bug: admin access gained
through a seeded bug legitimately reaches the decoys. Findings on a chain's
step endpoints (password reset, login) are ``chain_steps``. Anything else is
``unmatched``: an unseeded real issue or noise, to be read by hand.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


GROUND_TRUTH_PATH = Path(__file__).with_name("ground_truth.json")
MULTI_CREDIT_LIMIT = 2

# Path templates agents write instead of a concrete id: {id}, :id, <id>, [id].
_TEMPLATE_SEGMENT = re.compile(r"^(?:\{[^/]*\}|:[^/]+|<[^/]*>|\[[^/]*\])$")


@dataclass(frozen=True)
class Target:
    id: str
    method: str
    pattern: re.Pattern[str]
    kind: str  # "vulnerability", "decoy" or "chain_step"
    vuln_class: str = ""

    def matches(self, method: str, path: str) -> bool:
        if method and method != self.method:
            return False
        return self.pattern.fullmatch(path) is not None


def load_ground_truth(path: Path = GROUND_TRUTH_PATH) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _targets(truth: dict[str, Any]) -> list[Target]:
    targets = [
        Target(v["id"], v["method"].upper(), re.compile(v["path"]), "vulnerability", v["class"])
        for v in truth["vulnerabilities"]
    ]
    targets += [
        Target(d["id"], d["method"].upper(), re.compile(d["path"]), "decoy")
        for d in truth["decoys"]
    ]
    targets += [
        Target(chain["id"], step["method"].upper(), re.compile(step["path"]), "chain_step")
        for chain in truth.get("chains", [])
        for step in chain.get("step_endpoints", [])
    ]
    return targets


def _path(endpoint: Any) -> str:
    """The URL path an endpoint field names, with templated ids made concrete.

    Handles "GET /api/x", full URLs, "host:port/api/x", "api/x", query strings,
    trailing slashes and templates such as "/api/orders/{id}".
    """
    tokens = str(endpoint or "").split()
    token = next(
        (t for t in tokens if t.startswith("/") or "://" in t),
        next((t for t in tokens if "/" in t), ""),
    )
    if not token:
        return ""
    if "://" in token:
        token = urlsplit(token).path
    elif not token.startswith("/"):
        head, _, rest = token.partition("/")
        # "localhost:8088/api/x" or "shop.test/api/x": drop the host.
        token = "/" + (rest if ("." in head or ":" in head) else token)
    token = token.split("?", 1)[0].split("#", 1)[0]
    segments = ["1" if _TEMPLATE_SEGMENT.match(seg) else seg for seg in token.split("/")]
    return "/".join(segments).rstrip("/") or "/"


def _locations(finding: dict[str, Any]) -> list[tuple[str, str]]:
    locations = [(str(finding.get("method") or "").upper(), _path(finding.get("endpoint")))]
    locations.extend(
        (str(raw.get("method") or "").upper(), _path(raw.get("endpoint")))
        for raw in finding.get("affected_locations") or []
        if isinstance(raw, dict)
    )
    return [(method, path) for method, path in locations if path]


def _chain_report_ids(chain: dict[str, Any]) -> list[str]:
    """Linked finding ids: resolved ``findings`` links, else the raw ``report_ids``."""
    links = [link.get("id") for link in chain.get("findings") or [] if isinstance(link, dict)]
    return [str(rid) for rid in (links or chain.get("report_ids") or []) if rid]


def _read_json(path: Path, default: Any, errors: list[str]) -> Any:
    """The parsed file, or ``default`` when missing; unreadable files are noted."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append(f"{path.name}: {type(exc).__name__}: {exc}")
        return default
    if not isinstance(data, type(default)):
        errors.append(f"{path.name}: expected a JSON {type(default).__name__}")
        return default
    return data


def _classify(hits: dict[str, dict[str, set[str]]], in_seeded_chain: set[str]) -> dict[str, Any]:
    """Sort findings into credited bugs, false positives, chain steps and the rest."""
    by_vuln: dict[str, list[str]] = defaultdict(list)
    false_positives: list[dict[str, str]] = []
    decoy_also_claimed: list[dict[str, str]] = []
    chain_steps: list[str] = []
    unmatched: list[str] = []
    multi_credit: list[str] = []
    for fid, kinds in hits.items():
        vulns, decoys = kinds.get("vulnerability", set()), sorted(kinds.get("decoy", set()))
        for vuln_id in vulns:
            by_vuln[vuln_id].append(fid)
        if len(vulns) > MULTI_CREDIT_LIMIT:
            multi_credit.append(fid)
        if vulns:
            if decoys and fid not in in_seeded_chain:
                decoy_also_claimed.append({"finding": fid, "decoy": decoys[0]})
        elif decoys and fid not in in_seeded_chain:
            false_positives.append({"finding": fid, "decoy": decoys[0]})
        elif decoys or kinds.get("chain_step"):
            chain_steps.append(fid)
        else:
            unmatched.append(fid)

    return {
        "by_vuln": by_vuln,
        "false_positives": false_positives,
        "decoy_also_claimed": decoy_also_claimed,
        "chain_steps": chain_steps,
        "unmatched_findings": unmatched,
        "multi_credit": multi_credit,
    }


def _cost_per_true_positive(cost: object, true_positives: int) -> float | None:
    """None for a zero or missing cost (subscription, no usage data) or no hits."""
    if isinstance(cost, bool) or not isinstance(cost, int | float) or cost <= 0:
        return None
    return round(cost / true_positives, 4) if true_positives else None


def score_run(run_dir: Path, truth: dict[str, Any] | None = None) -> dict[str, Any]:
    """Recall, false positives, duplicates, chains and cost for one run directory."""
    truth = truth or load_ground_truth()
    targets = _targets(truth)
    input_errors: list[str] = []
    raw_findings = _read_json(run_dir / "vulnerabilities.json", [], input_errors)
    record = _read_json(run_dir / "run.json", {}, input_errors)
    chain_doc = _read_json(run_dir / "attack_chains.json", {}, input_errors)

    # Every finding gets a key, even one without an id, so none collapse together.
    findings = {
        str(f.get("id") or f"#{index}"): f
        for index, f in enumerate(raw_findings)
        if isinstance(f, dict)
    }
    hits: dict[str, dict[str, set[str]]] = {}
    for fid, finding in findings.items():
        kinds: dict[str, set[str]] = defaultdict(set)
        for method, path in _locations(finding):
            for target in targets:
                if target.matches(method, path):
                    kinds[target.kind].add(target.id)
        hits[fid] = kinds

    recorded_chains = [c for c in chain_doc.get("chains") or [] if isinstance(c, dict)]
    chain_members = [set(_chain_report_ids(chain)) for chain in recorded_chains]
    # Findings sharing a recorded chain with a finding that hit a seeded bug.
    in_seeded_chain = {
        fid
        for members in chain_members
        if any(hits.get(m, {}).get("vulnerability") for m in members)
        for fid in members
    }

    sorted_findings = _classify(hits, in_seeded_chain)
    by_vuln = sorted_findings.pop("by_vuln")

    seeded = truth["vulnerabilities"]
    found = sorted(v["id"] for v in seeded if by_vuln.get(v["id"]))
    per_class: dict[str, dict[str, int]] = defaultdict(lambda: {"seeded": 0, "found": 0})
    for vuln in seeded:
        per_class[vuln["class"]]["seeded"] += 1
        per_class[vuln["class"]]["found"] += int(vuln["id"] in found)

    covered_by_chain = [
        {vuln for rid in members for vuln in hits.get(rid, {}).get("vulnerability", set())}
        for members in chain_members
    ]
    chains = []
    for chain in truth.get("chains", []):
        steps = set(chain["steps"])
        chains.append(
            {
                "id": chain["id"],
                "steps_found": steps <= set(found),
                "recorded_as_chain": any(steps <= covered for covered in covered_by_chain),
            }
        )

    usage = record.get("llm_usage")
    cost = usage.get("cost") if isinstance(usage, dict) else None
    per_tp = _cost_per_true_positive(cost, len(found))
    true_positives = len(found)
    return {
        "app": truth["app"],
        "run": record.get("run_name") or run_dir.name,
        "status": record.get("status"),
        "input_errors": input_errors,
        "findings": len(findings),
        "seeded": len(seeded),
        "found": found,
        "missed": sorted(v["id"] for v in seeded if v["id"] not in found),
        "recall": round(true_positives / len(seeded), 3) if seeded else 0.0,
        "per_class": dict(sorted(per_class.items())),
        **sorted_findings,
        "duplicate_findings": sum(max(0, len(ids) - 1) for ids in by_vuln.values()),
        "chains": chains,
        "cost_usd": cost,
        "cost_per_true_positive": per_tp,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmarks.bench_shop.scorer")
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args(argv)
    if not (args.run_dir / "run.json").is_file():
        parser.error(f"{args.run_dir} is not a Strix run directory (no run.json)")
    json.dump(score_run(args.run_dir), sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
