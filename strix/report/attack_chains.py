"""Attack chains: several filed findings combined into one end-to-end attack.

Individual findings are rated on their own. The real risk is often a chain:
an IDOR that leaks e-mail addresses, plus a password reset that trusts the
Host header, adds up to account takeover. The root agent records such chains
with ``record_attack_chain``; this module validates them and turns them into
``attack_chains.json`` and an "Attack Chains" section of the report.
"""

from __future__ import annotations

from typing import Any

from strix.core.retest import as_list, as_mapping
from strix.tools.chaining.capabilities import describe, merge_grants


ATTACK_CHAINS_FILENAME = "attack_chains.json"
CHAIN_SEVERITIES = ("critical", "high", "medium", "low")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(("info", *reversed(CHAIN_SEVERITIES)))}
MAX_CHAINS = 50
MAX_STEPS = 12
_MAX_TEXT = 4000


def _text(value: Any, limit: int = _MAX_TEXT) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def validate_chain(
    *,
    title: str,
    steps: list[str],
    report_ids: list[str],
    impact: str,
    severity: str,
    known_report_ids: set[str],
    demonstrated: bool = False,
    evidence: str = "",
) -> tuple[dict[str, Any] | None, str | None]:
    """Normalize one chain, or return the error to show the agent."""
    title = _text(title, 200)
    impact = _text(impact)
    evidence = _text(evidence)
    severity = severity.strip().lower()
    clean_steps = [_text(step, 1000) for step in steps if _text(step)]
    ids: list[str] = []
    for raw in report_ids:
        rid = raw.strip()
        if rid and rid not in ids:
            ids.append(rid)

    error: str | None = None
    if not title:
        error = "title is required."
    elif len(ids) < 2:
        error = "A chain links at least two filed findings: pass two or more report_ids."
    elif unknown := [rid for rid in ids if rid not in known_report_ids]:
        error = (
            f"Unknown report id(s): {', '.join(unknown)}. Chain only findings filed in this "
            "scan (see list_reports); file a missing link first."
        )
    elif len(clean_steps) < 2:
        error = "Describe at least two steps: what the attacker does at each link."
    elif len(clean_steps) > MAX_STEPS:
        error = f"At most {MAX_STEPS} steps."
    elif not impact:
        error = "impact is required: what the attacker ends up with."
    elif severity not in CHAIN_SEVERITIES:
        error = f"severity must be one of: {', '.join(CHAIN_SEVERITIES)}."
    elif demonstrated and not evidence:
        error = (
            "evidence is required when demonstrated is true: the proxy request ids or "
            "commands that ran the combined path."
        )
    if error is not None:
        return None, error
    return {
        "title": title,
        "severity": severity,
        "report_ids": ids,
        "steps": clean_steps,
        "impact": impact,
        "demonstrated": demonstrated,
        **({"evidence": evidence} if demonstrated else {}),
    }, None


def cap_untested_severity(severity: str, linked_severities: list[str]) -> str:
    """The chain severity, lowered to its strongest finding's when the path was not run.

    A chain nobody executed is a hypothesis; rating it above the findings it is
    built from would publish a guess as the scan's headline risk.
    """
    ranks = [_SEVERITY_RANK[s] for s in linked_severities if s in _SEVERITY_RANK]
    if not ranks or _SEVERITY_RANK.get(severity, -1) <= max(ranks):
        return severity
    # Never below "low": "info" is not a chain severity.
    best = max(*ranks, _SEVERITY_RANK["low"])
    return next((name for name, rank in _SEVERITY_RANK.items() if rank == best), severity)


def build_attack_chain_document(
    chains: list[dict[str, Any]],
    reports: list[dict[str, Any]],
) -> dict[str, Any]:
    """Chains with each linked finding's title and severity resolved.

    A finding deleted after the chain was recorded stays listed, flagged
    ``missing``, so the chain is never silently shortened.
    """
    by_id = {str(r.get("id")): r for r in reports if r.get("id")}
    out: list[dict[str, Any]] = []
    for chain in chains:
        links: list[dict[str, Any]] = []
        grants: list[dict[str, Any]] = []
        for raw_id in as_list(chain.get("report_ids")):
            rid = str(raw_id)
            report = by_id.get(rid)
            if report is None:
                links.append({"id": rid, "missing": True})
                continue
            grants = merge_grants(grants, report.get("grants"))
            links.append(
                {
                    "id": rid,
                    "title": report.get("title", ""),
                    "severity": str(report.get("severity") or "").lower(),
                }
            )
        highest = max(
            (_SEVERITY_RANK.get(link.get("severity", ""), -1) for link in links), default=-1
        )
        chain_rank = _SEVERITY_RANK.get(str(chain.get("severity")), -1)
        out.append(
            {
                **chain,
                "findings": links,
                # With no surviving linked finding there is nothing to escalate from.
                "escalates": highest >= 0 and chain_rank > highest,
                # What the linked findings hand the attacker along the way.
                **({"grants": grants} if grants else {}),
            }
        )
    order = {name: rank for rank, name in enumerate(CHAIN_SEVERITIES)}
    out.sort(key=lambda c: (order.get(str(c.get("severity")), 9), str(c.get("id"))))
    return {"chains": out, "total": len(out)}


def render_attack_chains_markdown(document: dict[str, Any]) -> str:
    chains = [as_mapping(raw) or {} for raw in as_list(document.get("chains"))]
    if not chains:
        return ""
    lines = [
        "## Attack Chains",
        "",
        "Findings that combine into a larger attack. Fixing any one link breaks the chain; "
        "the link that is cheapest to fix is usually the best place to start.",
        "",
    ]
    for chain in chains:
        severity = str(chain.get("severity", "")).upper()
        lines.append(f"### {chain.get('id', '')}: {chain.get('title', '')} ({severity})")
        lines.append("")
        if chain.get("demonstrated") is False:
            lines.append(
                "_Not demonstrated end to end: each link is a filed finding, but the combined "
                "path was not run. Rated no higher than its strongest finding._"
            )
            lines.append("")
        elif chain.get("escalates"):
            lines.append("_Rated higher than any single finding in it._")
            lines.append("")
        lines.append("**Findings:**")
        for link in (as_mapping(raw) or {} for raw in as_list(chain.get("findings"))):
            if link.get("missing"):
                lines.append(f"- {link['id']} (finding no longer in the report)")
            else:
                sev = str(link.get("severity") or "").upper()
                lines.append(f"- {link['id']}: {link.get('title', '')} ({sev})")
        lines.append("")
        lines.append("**Steps:**")
        lines.extend(f"{n}. {step}" for n, step in enumerate(as_list(chain.get("steps")), 1))
        lines.append("")
        lines.append(f"**Impact:** {chain.get('impact', '')}")
        lines.append("")
        if chain.get("demonstrated") and chain.get("evidence"):
            lines.append(f"**Demonstrated:** {chain['evidence']}")
            lines.append("")
        grants = [g for raw in as_list(chain.get("grants")) if (g := as_mapping(raw))]
        if grants:
            lines.append(f"**Attacker gains along the way:** {describe(grants)}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"
