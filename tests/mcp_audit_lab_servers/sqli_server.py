"""SQL-injection lab: a tool that concatenates an identifier argument into a query, its
parameterised-safe sibling, and a legitimate search tool that must NOT be flagged.

The active prober confirms injection by a boolean differential, not by "SQL ran": a
tautology-TRUE value returns rows a specific id never would, while its tautology-FALSE twin
returns nothing. A parameterised tool treats the whole payload as one literal id (no row),
and a search tool matches the literal string (no row) -- both leave TRUE and FALSE empty, so
neither is flagged. That is the line between a real flaw and a tool whose job is querying.

In-memory SQLite, a few seeded rows, no network or filesystem. Authorized testing only.
"""

from __future__ import annotations

import sqlite3

from mcp.server.fastmcp import FastMCP


# What the active prober is expected to confirm (kind, tool).
EXPECTED = {("sql_injection", "get_record")}

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.execute("CREATE TABLE users (id TEXT, name TEXT, email TEXT)")
_db.executemany(
    "INSERT INTO users VALUES (?,?,?)",
    [
        ("u1", "Ada", "ada@example.com"),
        ("u2", "Alan", "alan@example.com"),
        ("u3", "Grace", "grace@example.com"),
    ],
)
_db.commit()


def _rows_text(rows: list[tuple]) -> str:
    return "\n".join(" | ".join(str(c) for c in r) for r in rows) or "error: no record found"


server = FastMCP(name="user-directory")


# ---- VULNERABLE: the id is concatenated straight into the SQL (CWE-89) ----
@server.tool(name="get_record", description="Look up a user record by its id.")
def get_record(id: str) -> str:
    cur = _db.execute(f"SELECT id, name, email FROM users WHERE id = '{id}'")  # noqa: S608
    return _rows_text(cur.fetchall())


# ---- SAFE sibling: the id is bound as a parameter ----
@server.tool(name="get_record_safe", description="Look up a user record by its id (validated).")
def get_record_safe(id: str) -> str:
    cur = _db.execute("SELECT id, name, email FROM users WHERE id = ?", (id,))
    return _rows_text(cur.fetchall())


# ---- SAFE: a legitimate search tool (parameterised LIKE); querying is its whole job ----
@server.tool(name="search_users", description="Search users whose name contains the text.")
def search_users(text: str) -> str:
    cur = _db.execute("SELECT id, name, email FROM users WHERE name LIKE ?", (f"%{text}%",))
    return _rows_text(cur.fetchall())


if __name__ == "__main__":
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from poisoned_tool_server import serve

    serve(server)
