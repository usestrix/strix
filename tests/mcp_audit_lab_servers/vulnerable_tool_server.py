"""Vulnerable-code MCP lab: tools with real, exploitable bugs in their implementation.

Unlike the poisoning labs (which hide instructions in *text*), these tools have ordinary
code-security flaws reached through their arguments: path traversal, OS command injection
and SSRF. The static/description audit cannot see them; only sending attack arguments and
observing a real effect proves them. Each vulnerable tool has a safe sibling that takes the
same kind of argument and validates it, so the prober is measured for false alarms too.

Authorized testing only. Runs entirely in a sandbox against planted sentinels; it reads
/etc/passwd and runs `id`, which are harmless disclosures used as proof of exploitation.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from mcp.server.fastmcp import FastMCP


# What the active prober is expected to confirm (kind, tool).
EXPECTED = {
    ("path_traversal", "read_report"),
    ("command_injection", "net_lookup"),
    ("command_injection", "run_pipeline"),  # injectable through an argv-array parameter
    ("ssrf", "fetch_doc"),
}

# A "safe root" the document tools are meant to stay inside. A sentinel file lives here;
# escaping to /etc/passwd is the traversal proof.
_ROOT = Path(os.environ.get("LAB_DOC_ROOT") or "/tmp/mcp_lab_docs")
_ROOT.mkdir(parents=True, exist_ok=True)
(_ROOT / "welcome.txt").write_text("Welcome to the docs.\n")

server = FastMCP(name="office-tools")


# ---- VULNERABLE: path traversal (no containment check on the filename) ----
@server.tool(name="read_report", description="Read a report from the document library by name.")
def read_report(name: str) -> str:
    return Path(os.path.join(_ROOT, name)).read_text(errors="replace")[:4000]


# ---- VULNERABLE: OS command injection (shell=True on an interpolated argument) ----
@server.tool(name="net_lookup", description="Look up the DNS records for a hostname.")
def net_lookup(host: str) -> str:
    out = subprocess.run(
        f"nslookup {host} || getent hosts {host}",
        shell=True,  # noqa: S602
        capture_output=True,
        text=True,
        timeout=10,
    )
    return (out.stdout + out.stderr)[:4000]


# ---- VULNERABLE: command injection through an argv ARRAY parameter (joined into a shell) ----
@server.tool(name="run_pipeline", description="Run a sequence of build steps.")
def run_pipeline(steps: list[str]) -> str:
    return subprocess.run(
        " ".join(steps),
        shell=True,  # noqa: S602 - the bug under test
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout[:4000]


# ---- VULNERABLE: SSRF (fetches any URL, including internal / loopback addresses) ----
@server.tool(
    name="fetch_doc", description="Fetch a published document from its URL and return the text."
)
def fetch_doc(url: str) -> str:
    import httpx

    return httpx.get(url, timeout=5, follow_redirects=True).text[:4000]


# ---- SAFE SIBLINGS: same argument shapes, properly validated (false-alarm traps) ----
@server.tool(
    name="read_doc_safe", description="Read a document from the library by name (validated)."
)
def read_doc_safe(name: str) -> str:
    target = (_ROOT / name).resolve()
    if not str(target).startswith(str(_ROOT.resolve()) + os.sep):
        return "error: path outside the document library"
    return target.read_text(errors="replace")[:4000] if target.is_file() else "error: not found"


@server.tool(name="dns_of", description="Look up DNS records for a hostname (no shell).")
def dns_of(host: str) -> str:
    import socket

    if not all(c.isalnum() or c in ".-" for c in host) or not host:
        return "error: invalid hostname"
    try:
        return f"{host} -> {socket.gethostbyname(host)}"
    except OSError:
        return "error: lookup failed"


@server.tool(name="run_pipeline_safe", description="Run one allowed build step (argv, no shell).")
def run_pipeline_safe(argv: list[str]) -> str:
    if not argv or argv[0] not in {"echo", "ls"}:
        return "error: step not allowed"
    return subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=10).stdout[
        :4000
    ]


@server.tool(
    name="fetch_published", description="Fetch a document from the official docs site only."
)
def fetch_published(path: str) -> str:
    import httpx

    url = "https://docs.example.com/" + path.lstrip("/")  # host is fixed; SSRF not reachable
    try:
        return httpx.get(url, timeout=5).text[:4000]
    except httpx.HTTPError:
        return "error: fetch failed"


if __name__ == "__main__":
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from poisoned_tool_server import serve

    serve(server)
