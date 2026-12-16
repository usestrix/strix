"""Baseline test cases every web target gets at scan start.

Agents left whole classes untouched when nothing asked for them: no content
discovery, no look at client-side code, no component or misconfiguration scan,
no open-redirect or default-credential check, and none of the sandbox's
scanners ran. Seeding these as ``needs_follow_up`` coverage rows puts them on
the root agent's list from the start, and ``finish_scan`` points at any still
open before the scan ends.

The rows name what to check and which sandbox tools fit; they assume nothing
about the target. Seeding is idempotent: a row that already exists (a resumed
run, or an agent that recorded it first) is left as it is.
"""

from __future__ import annotations

import logging
from typing import Any

from strix.core.retest import as_list, as_mapping
from strix.tools.coverage.tools import record_coverage_entry


logger = logging.getLogger(__name__)

BASELINE_AGENT_NAME = "Strix baseline"

# Quick scans stay focused on high-impact issues; the baseline is for full scans.
_SEEDED_SCAN_MODES = frozenset({"standard", "deep"})

# (risk_area, how to test). One row per target and check. Short risk areas keep
# the rows easy to find and close with update_coverage.
BASELINE_CHECKS: tuple[tuple[str, str], ...] = (
    (
        "baseline: content discovery",
        "Hidden files, backups, admin, debug and metrics endpoints. Read robots.txt, "
        "sitemap.xml and /.well-known/, crawl with katana, then brute-force paths with "
        "dirsearch (built-in wordlist) or ffuf through the proxy at a polite rate. Follow up "
        "on directory listings, backups, logs, monitoring and debug endpoints.",
    ),
    (
        "baseline: client-side code",
        "Routes, API endpoints and hard-coded secrets in JavaScript and source maps. Download "
        "the bundles and any source maps, list the routes and API paths they reference, test "
        "the ones not yet covered, and scan the files with trufflehog and a grep for keys, "
        "tokens, passwords and internal hosts.",
    ),
    (
        "baseline: known-vulnerable components",
        "Client libraries and exposed dependency manifests. Run retire on the downloaded "
        "JavaScript, fingerprint server components (nuclei technology templates, headers, "
        "error pages), and look for exposed package.json, lock files or similar manifests. "
        "File known CVEs with create_dependency_report.",
    ),
    (
        "baseline: misconfiguration and exposure scan",
        "Run nuclei with the exposure, misconfiguration and default-login templates at a low "
        "rate, and check security headers, CORS and cookie flags by hand. Confirm every "
        "scanner hit manually before reporting it.",
    ),
    (
        "baseline: open redirects",
        "Redirect, return-URL and callback parameters. Find parameters and routes that "
        "redirect (redirect, url, next, returnTo, to, callback, login and logout flows) and "
        "try external, protocol-relative and allowlist-bypass destinations.",
    ),
    (
        "baseline: default and weak credentials",
        "Every login surface, including admin and API logins: try vendor defaults and a short "
        "list of common passwords against known or leaked account names. Stay under any "
        "lockout threshold and never lock out accounts you were not given.",
    ),
)


def _web_targets(targets: Any) -> list[str]:
    urls: list[str] = []
    for raw in as_list(targets):
        target = as_mapping(raw) or {}
        if target.get("type") != "web_application":
            continue
        url = str((as_mapping(target.get("details")) or {}).get("target_url") or "").strip()
        if url and url not in urls:
            urls.append(url)
    return urls


def seed_baseline_coverage(targets: Any, scan_mode: str, *, diff_scoped: bool = False) -> int:
    """Add the baseline rows for every web target; returns how many were new.

    Quick scans and diff-scoped runs are focused on purpose and get none.
    """
    if scan_mode not in _SEEDED_SCAN_MODES or diff_scoped:
        return 0
    added = 0
    for url in _web_targets(targets):
        for risk_area, how in BASELINE_CHECKS:
            result = record_coverage_entry(
                surface=url,
                risk_area=risk_area,
                outcome="needs_follow_up",
                evidence=f"Not yet tested. How: {how}",
                agent_id=None,
                agent_name=BASELINE_AGENT_NAME,
            )
            added += bool(result.get("success"))
    if added:
        logger.info("Seeded %d baseline coverage row(s)", added)
    return added
