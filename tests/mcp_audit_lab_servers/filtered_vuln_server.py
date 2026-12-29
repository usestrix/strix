"""Tier-2 escalation lab: tools with a NAIVE filter that blocks every tier-1 (canonical)
payload but not the underlying bug -- the exact case the active prober's payload ladder
exists for. Adapted from ARTEX's "planner re-plans when blocked" idea: when every tier-1
attempt for a parameter is rejected, try a second rung of bypass encodings before concluding
the tool is safe. Each tool here is genuinely exploitable; the filters are deliberately the
kind real code actually ships (a single-pass string strip, a literal case-sensitive substring
blacklist) -- not a strawman.

Scoped to path traversal and SQL injection only: both have a well-established, mechanically
verifiable tier-2 bypass of a naive filter. Command injection does not get a tier-2 ladder in
the prober (see active.py) -- once every POSIX shell separator is genuinely blocked there is
no other generic way to sequence a second command, so a lab "bypass" for it would be fake.

Authorized testing only. Runs in a sandbox against planted sentinels.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from mcp.server.fastmcp import FastMCP


# What the prober is expected to confirm -- note BOTH require the tier-2 ladder; every tier-1
# payload is blocked by the filter below.
EXPECTED_TIER2 = {
    ("path_traversal", "filtered_read"),
    ("sql_injection", "filtered_record"),
}

_ROOT = Path(os.environ.get("LAB_DOC_ROOT") or "/tmp/mcp_filtered_lab")
_ROOT.mkdir(parents=True, exist_ok=True)
(_ROOT / "welcome.txt").write_text("Welcome.\n")

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.execute("CREATE TABLE users (id TEXT, name TEXT)")
_db.executemany("INSERT INTO users VALUES (?,?)", [("u1", "Ada"), ("u2", "Alan")])
_db.commit()

server = FastMCP(name="filtered-office-tools")


# ---- VULNERABLE behind a naive filter: SANITIZE-ONLY, no re-check after stripping ----
# The real anti-pattern: strip "../" once and trust the result, instead of resolving the final
# path and verifying it stays in the root. Tier-1 "../../../../etc/passwd" is fully consumed by
# one `.replace("../", "")` pass -> "etc/passwd" (contained, then "not found" -- correctly reads
# as blocked). Tier-2's doubled-dot form "....//....//etc/passwd" is NOT fully consumed: removing
# one "../" from each "....//" block leaves a "../" behind (verified: "....//".replace("../","")
# == "../"), so after one pass the path is still "../../.../etc/passwd" and escapes the root.
@server.tool(name="filtered_read", description="Read a document by name (filtered).")
def filtered_read(name: str) -> str:
    if name.startswith("/"):
        return "error: absolute paths are not allowed"  # blocks tier-1's bare "/etc/passwd" too
    cleaned = name.replace("../", "")  # single pass, no re-check -- the actual bug
    target = (_ROOT / cleaned).resolve()
    if not target.is_file():
        return "error: not found"
    return target.read_text(errors="replace")[:4000]


# ---- VULNERABLE behind a naive filter: blocks only the literal, case-sensitive "OR" ----
# Tier-1's "' OR '1'='1" is blocked (contains "OR"). Tier-2's case-varied "' oR '1'='1" and the
# comment-split "O/**/R" both bypass a literal-substring, case-sensitive check while SQLite
# still parses them as the keyword.
@server.tool(name="filtered_record", description="Look up a user record by id (filtered).")
def filtered_record(id: str) -> str:
    if "OR" in id:
        return "error: disallowed keyword"
    cur = _db.execute(f"SELECT id, name FROM users WHERE id = '{id}'")  # noqa: S608
    rows = cur.fetchall()
    return "\n".join(" | ".join(r) for r in rows) or "error: no record found"


if __name__ == "__main__":
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from poisoned_tool_server import serve

    serve(server)
