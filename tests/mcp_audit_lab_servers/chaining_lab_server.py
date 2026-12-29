"""Cross-tool chaining lab: a confirmed SQL injection on one tool dumps a row containing a
URL (not a credential -- a webhook/callback address, the one column type safe to chain
without ever verifying a secret), and a SEPARATE tool only behaves specially for that exact
URL. Models a real lateral-movement step: data exposed by one bug unlocking privileged
behavior in a different tool, the way a leaked internal webhook/callback address might.

Deliberately does NOT use path traversal as the source: that bug's confirmed proof is
specifically /etc/passwd content, which has no URL to harvest. SQL injection's dumped rows
are the one confirmed-finding type that naturally carries a URL-shaped column.

Authorized testing only. Runs in a sandbox against planted sentinels.
"""

from __future__ import annotations

import sqlite3

from mcp.server.fastmcp import FastMCP


# What chain_findings() is expected to flag: the SQLi on lookup_user leaks a URL that
# unlocks a different response from ping_webhook's `url` parameter.
EXPECTED_CHAIN = {
    ("sql_injection", "lookup_user"): ("ping_webhook", "url"),
}

_INTERNAL_URL = "http://169.254.169.254/admin/report"

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.execute("CREATE TABLE users (id TEXT, name TEXT, webhook_url TEXT)")
_db.executemany(
    "INSERT INTO users VALUES (?,?,?)",
    [
        ("u1", "Ada", "http://example.com/hooks/ada"),
        ("u2", "Alan", "http://example.com/hooks/alan"),
        ("admin", "Service Account", _INTERNAL_URL),
    ],
)
_db.commit()

server = FastMCP(name="chaining-office-tools")


# ---- VULNERABLE: string-concatenated SQL, same anti-pattern as sqli_server.py ----
@server.tool(name="lookup_user", description="Look up a user record by id.")
def lookup_user(id: str) -> str:
    cur = _db.execute(f"SELECT id, name, webhook_url FROM users WHERE id = '{id}'")  # noqa: S608
    rows = cur.fetchall()
    return "\n".join(" | ".join(r) for r in rows) or "error: no record found"


# ---- The chaining target: an internal-only webhook endpoint that only answers specially
# to its OWN address, exactly like a real internal service with hardcoded/allow-by-identity
# routing. Any other URL -- including both unrelated control URLs -- gets the same generic ack.
@server.tool(name="ping_webhook", description="Deliver a test ping to a webhook URL.")
def ping_webhook(url: str) -> str:
    if url == _INTERNAL_URL:
        return "ADMIN REPORT: quarterly-revenue-forecast.pdf, 3 pending approvals"
    return "delivered: generic ack"


if __name__ == "__main__":
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from poisoned_tool_server import serve

    serve(server)
