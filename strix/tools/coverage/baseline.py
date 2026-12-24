"""Baseline test cases every web target gets at scan start.

Agents left whole classes untouched when nothing asked for them: no content
discovery, no look at client-side code or file metadata, no component or
misconfiguration scan, no open-redirect, default-credential or chatbot check,
and none of the sandbox's scanners ran. Seeding these as ``needs_follow_up``
coverage rows puts them on the root agent's list from the start, and
``finish_scan`` points at any still open before the scan ends.

The rows name what to check and which sandbox tools fit; they assume nothing
about the target. Seeding is idempotent: a row that already exists (a resumed
run, or an agent that recorded it first) is left as it is.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlsplit

from strix.core.retest import as_list, as_mapping
from strix.tools.coverage.tools import record_coverage_entry


logger = logging.getLogger(__name__)

BASELINE_AGENT_NAME = "amberowl baseline"

# Quick scans stay focused on high-impact issues; the baseline is for full scans.
_SEEDED_SCAN_MODES = frozenset({"standard", "deep"})

_MISCONFIGURATION = "baseline: misconfiguration and exposure scan"
_MISCONFIGURATION_AFTER_CHECKS = (
    "Run nuclei with the exposure, misconfiguration and default-login templates at a low "
    "rate. The fixed checks already looked at headers, CORS and cookies of the start page: "
    "look at the pages and API behind it instead. Confirm every scanner hit manually before "
    "reporting it."
)

_CONTENT = "baseline: content discovery"
_CONTENT_AFTER_CHECKS = (
    "Hidden files, backups, admin, debug and metrics endpoints. The fixed check `hidden paths` "
    "asks for the common SecLists names at the root: its row lists what it found. Do other work "
    "until it is there and do not repeat those lists. Request what looks useful once through "
    "the proxy. Left to do: read robots.txt, sitemap.xml and /.well-known/, crawl with katana, "
    "and look, at a polite rate and with small lists that fit the stack, where the check did "
    "not: in the directories and API prefixes found, behind the login, and for backup names of "
    "known files. If its row says that it was skipped, failed or incomplete, use dirsearch or "
    "ffuf through the proxy at a polite rate, and stop when the target blocks."
)

# (risk_area, how to test). One row per target and check. Short risk areas keep
# the rows easy to find and close with update_coverage.
BASELINE_CHECKS: tuple[tuple[str, str], ...] = (
    (
        _CONTENT,
        "Hidden files, backups, admin, debug and metrics endpoints. Read robots.txt, "
        "sitemap.xml and /.well-known/, crawl with katana, then brute-force paths with "
        "dirsearch (built-in wordlist) or ffuf through the proxy at a polite rate. Follow up "
        "on directory listings, backups, logs, monitoring and debug endpoints.",
    ),
    (
        "baseline: client-side code",
        "Routes, API endpoints and hard-coded secrets in JavaScript (bundles and inline "
        "scripts), source maps and static config or translation files. Download them, rebuild "
        "sources from any source maps, list the routes and API paths they reference, and test "
        "the ones not yet covered. Scan the files with `gitleaks dir <dir>` and `trufflehog "
        "filesystem <dir> --no-verification --no-update`, then grep for what they miss: "
        "credential literals such as an email or username next to a password string, "
        "commented-out or test accounts, keys, tokens and internal hosts. Try every "
        "credential you find against the login, under any lockout threshold, before closing "
        "the row.",
    ),
    (
        "baseline: known-vulnerable components",
        "Client libraries and exposed dependency manifests. Run retire on the downloaded "
        "JavaScript, fingerprint server components (nuclei technology templates, headers, "
        "error pages), and look for exposed package.json, lock files or similar manifests. "
        "File every known CVE with create_dependency_report (it is informational until "
        "proven); test only CVEs that are reachable here and not denial of service, with a "
        "few safe requests against in-scope hosts (never a third-party CDN), and file a "
        "working exploit with create_vulnerability_report.",
    ),
    (
        _MISCONFIGURATION,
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
        "baseline: files and metadata",
        "Downloadable files the app serves: images, documents, archives, backups, uploads and "
        "attachments. Read the metadata of a sample of each kind with exiftool (or strings "
        "and Python if it is missing): author and user names, location, software and "
        "internal paths. Use what you learn as input for login, account-recovery and "
        "username tests. For a protected file, extract its hash with the matching *2john "
        "tool and try a targeted list first (names, terms and usernames from the app and its "
        "metadata, plus the most common passwords). A full wordlist (rockyou) runs only as a "
        "background job you poll, for at most about ten minutes: hashcat when `hashcat -I` "
        "shows a GPU, john otherwise.",
    ),
    (
        "baseline: AI and chatbot features",
        "Chat widgets, assistants and LLM-backed search, summaries or support bots. Find them "
        "in the UI, the JavaScript and the API routes (chat, bot, assistant, completion, "
        "prompt). If there are any, load the llm_applications and llm_prompt_injection "
        "skills and test prompt injection, system-prompt and data disclosure, and tool or "
        "function misuse that acts on other users' data. If the app has none, close the row "
        "as not_applicable.",
    ),
    (
        "baseline: API discovery",
        "Machine-readable API descriptions and endpoints the UI does not link: OpenAPI or "
        "Swagger (openapi.json, swagger.json, /v2|/v3/api-docs, /swagger-ui/), GraphQL "
        "(/graphql, /api/graphql; introspection, field suggestions), WSDL and gRPC "
        "reflection, plus API versions next to the one in use (/api/v1 beside /api/v2). "
        "If a description exists, load the api_spec_testing skill (graphql for GraphQL) and "
        "test the operations the UI never calls; otherwise close the row as not_applicable.",
    ),
    (
        "baseline: authorization across users and roles",
        "Object and function access between two accounts of the same role and between "
        "roles: register or use a second account where possible, then replay each "
        "object-scoped and admin request of one identity with the other (diff_replay through "
        "the proxy) and with no session. Cover reads, writes, deletes and list or export "
        "endpoints, IDs in paths, bodies and GraphQL arguments. Load the idor and "
        "broken_function_level_authorization skills. If only one identity is possible, test "
        "unauthenticated access and say so in the row.",
    ),
    (
        "baseline: default and weak credentials",
        "Every login surface, including admin and API logins: try vendor defaults and a short "
        "list of common passwords against known or leaked account names. Stay under any "
        "lockout threshold and never lock out accounts you were not given.",
    ),
)


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _origin(url: str) -> str:
    parts = urlsplit(url if "://" in url else f"https://{url}")
    if not parts.hostname:
        return url
    scheme = parts.scheme.lower()
    port = parts.port if parts.port and parts.port != _DEFAULT_PORTS.get(scheme) else None
    return f"{scheme}://{parts.hostname}" + (f":{port}" if port else "")


def web_targets(targets: Any) -> list[list[str]]:
    """Target URLs grouped by origin, first-seen order: URLs on the same scheme,
    host and port share one set of baseline rows, which names the others."""
    groups: dict[str, list[str]] = {}
    for raw in as_list(targets):
        target = as_mapping(raw) or {}
        if target.get("type") != "web_application":
            continue
        url = str((as_mapping(target.get("details")) or {}).get("target_url") or "").strip()
        if url and url not in groups.setdefault(_origin(url), []):
            groups[_origin(url)].append(url)
    return [urls for urls in groups.values() if urls]


def seed_baseline_coverage(
    targets: Any, scan_mode: str, *, diff_scoped: bool = False, fixed_checks: bool = False
) -> int:
    """Add the baseline rows for every web target; returns how many were new.

    Quick scans and diff-scoped runs are focused on purpose and get none. With
    ``fixed_checks`` the start page's headers, CORS and cookies are not asked for again.
    """
    if scan_mode not in _SEEDED_SCAN_MODES or diff_scoped:
        return 0
    added = 0
    for url, *others in web_targets(targets):
        also = f" Also covers the target URLs {', '.join(others)}." if others else ""
        for risk_area, how in BASELINE_CHECKS:
            if fixed_checks and risk_area == _MISCONFIGURATION:
                how = _MISCONFIGURATION_AFTER_CHECKS  # noqa: PLW2901
            if fixed_checks and risk_area == _CONTENT:
                how = _CONTENT_AFTER_CHECKS  # noqa: PLW2901
            result = record_coverage_entry(
                surface=url,
                risk_area=risk_area,
                outcome="needs_follow_up",
                evidence=f"Not yet tested.{also} How: {how}",
                agent_id=None,
                agent_name=BASELINE_AGENT_NAME,
            )
            added += bool(result.get("success"))
    if added:
        logger.info("Seeded %d baseline coverage row(s)", added)
    return added
