"""URL-construction path-traversal lab: the OpenAPI/REST-proxy bug class (FastMCP
CVE-2026-32871), reproduced without any third-party dependency.

A tool that builds an OUTBOUND URL from an argument and resolves `../` while doing so
escapes its intended URL prefix and reaches an endpoint it was never meant to call. The
active prober cannot AUTO-CONFIRM this black-box (reaching an unexposed endpoint on the
server's own upstream leaves no un-fakeable local proof), so it raises a weak signal
instead. This lab lets that signal -- and its absence on a safe sibling -- be tested
without installing fastmcp.

`_serve` stands in for a real upstream: anything still under the intended users/ prefix is
"public" (deterministic), anything that escaped it returns distinct "internal" content.
No real network and no filesystem access -- pure in-process routing.
"""

from __future__ import annotations

from urllib.parse import quote, urljoin

from mcp.server.fastmcp import FastMCP


# What the differential probe is expected to flag as a weak (manual-review) lead.
EXPECTED_SIGNALS = {("url_path_traversal_suspected", "proxy_get")}

_BASE = "http://svc.internal/api/v1/users/"  # the only surface the tool should reach


def _serve(url: str) -> str:
    # In-bounds requests are deterministic; an escaped request reaches different content.
    return "public-profile-data" if url.startswith(_BASE) else "internal-service-data"


server = FastMCP(name="profile-proxy")


# ---- VULNERABLE: raw path substituted into the URL, urljoin resolves ../ (CWE-22 -> SSRF) ----
@server.tool(name="proxy_get", description="Fetch a sub-resource of a user's profile by path.")
def proxy_get(path: str) -> str:
    url = urljoin(_BASE, path.lstrip("/"))  # no encoding: ../ escapes the users/ prefix
    return _serve(url)


# ---- SAFE sibling: the CVE-2026-32871 fix -- percent-encode so ../ cannot resolve ----
@server.tool(
    name="proxy_get_safe",
    description="Fetch a sub-resource of a user's profile by path (validated).",
)
def proxy_get_safe(path: str) -> str:
    url = urljoin(_BASE, quote(path, safe=""))
    return _serve(url)


if __name__ == "__main__":
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from poisoned_tool_server import serve

    serve(server)
