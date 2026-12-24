"""An index beside the recorded traffic, so that a search need not read all of it.

One process fills it in the background (``proxy_api.py index``), and the recording never
waits for it. The index only narrows a search down: every hit is still compared with the
entry itself, and what is not indexed yet is read as before. So the results are the same
with a current index, an old one or none.

Only the standard library is used, so the module also works inside the sandbox.
"""

from __future__ import annotations

import sqlite3
import time
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path


# Endpoints hold status -1 for requests that got no answer.
_SCHEMA = """
BEGIN IMMEDIATE;
CREATE VIRTUAL TABLE IF NOT EXISTS words USING fts5(
    text, content='', columnsize=0, detail='none', tokenize='trigram case_sensitive 1'
);
CREATE TABLE IF NOT EXISTS unsearchable (id INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS endpoints (
    host TEXT NOT NULL COLLATE NOCASE,
    port INTEGER NOT NULL,
    is_tls INTEGER NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL,
    hits INTEGER NOT NULL,
    newest INTEGER NOT NULL,
    PRIMARY KEY (host, port, path, method, is_tls, status)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS state (indexed INTEGER NOT NULL, created_at REAL);
INSERT INTO state SELECT 0, NULL WHERE NOT EXISTS (SELECT 1 FROM state);
COMMIT;
"""
_BATCH_ROWS = 500
_BATCH_BYTES = 16 << 20
# Bytes that are no text have so many different trigrams that the index would outgrow them.
_MAX_TEXT = 2 << 20
_MAX_TRIGRAMS = 16
_PAUSE = 0.3
_BUSY_SECONDS = 10.0


def index_file(history: Path) -> Path:
    return history.with_name(f"{history.stem}-index.db")


def all_of(parts: Iterable[str]) -> str:
    """What must be in an entry for all of ``parts``; an empty part says nothing."""
    known = [part for part in parts if part]
    return f"({' AND '.join(known)})" if known else ""


def one_of(parts: Iterable[str]) -> str:
    known = list(parts)
    return f"({' OR '.join(known)})" if all(known) else ""


def containing(value: str) -> str:
    """The question to the index for entries that may contain ``value``, or nothing.

    It is only asked about ASCII: other letters change their bytes with their case.
    """
    if not value.isascii() or "\0" in value:
        return ""
    value = value.lower()
    trigrams = list(dict.fromkeys(value[i : i + 3] for i in range(len(value) - 2)))
    step = -(-len(trigrams) // _MAX_TRIGRAMS) or 1
    return all_of('"' + part.replace('"', '""') + '"' for part in trigrams[::step])


class HistoryIndex:
    """The writing side. ``history`` is a connection to the recorded traffic."""

    def __init__(self, history: sqlite3.Connection, file: Path) -> None:
        self._history = history
        file.touch(mode=0o600)
        file.chmod(0o600)
        self._db = sqlite3.connect(file, timeout=_BUSY_SECONDS, autocommit=True)
        try:
            self._db.execute("PRAGMA journal_mode = WAL")
            self._db.execute("PRAGMA synchronous = NORMAL")
            self._db.executescript(_SCHEMA)
        except BaseException:
            self._db.close()
            raise

    def close(self) -> None:
        self._db.close()

    def add_new(self) -> int:
        """Index the next entries and return how many there were."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            done = self._add_batch()
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")
        return done

    def _add_batch(self) -> int:
        last, moment = self._db.execute("SELECT indexed, created_at FROM state").fetchone()
        there = self._history.execute("SELECT created_at FROM exchanges WHERE id = ?", (last,))
        if last and there.fetchone() != (moment,):
            # The history has lost entries, after a crash of the computer for example, and
            # gives their numbers to others.
            self._db.execute("INSERT INTO words (words) VALUES ('delete-all')")
            self._db.execute("DELETE FROM unsearchable")
            self._db.execute("DELETE FROM endpoints")
            self._db.execute("UPDATE state SET indexed = 0, created_at = NULL")
            last = 0
        rows = self._history.execute(
            "SELECT id, protocol, host, port, is_tls, method, path, query, ifnull(status, -1), "
            "created_at, request_raw, ifnull(response_raw, x'') FROM exchanges WHERE id > ? "
            "ORDER BY id LIMIT ?",
            (last, _BATCH_ROWS),
        )
        count = size = 0
        for number, protocol, host, port, is_tls, method, path, query, status, sent, *raw in rows:
            names = f"{host}\n{path}\n{query}".lower().encode()
            text = b"\n".join([names, *raw]).lower()
            if len(text) > _MAX_TEXT or b"\0" in text:
                self._db.execute("INSERT INTO unsearchable VALUES (?)", (number,))
            else:
                # Latin-1 makes each byte a letter, so the trigrams are those of the bytes.
                self._db.execute(
                    "INSERT INTO words (rowid, text) VALUES (?, ?)",
                    (number, text.decode("latin-1")),
                )
            if protocol != "websocket" and method:
                self._db.execute(
                    "INSERT INTO endpoints VALUES (?, ?, ?, ?, ?, ?, 1, ?) "
                    "ON CONFLICT DO UPDATE SET hits = hits + 1, newest = excluded.newest",
                    (host, port, is_tls, method, path, status, number),
                )
            last, moment = number, sent
            count, size = count + 1, size + len(text)
            if size > _BATCH_BYTES:
                break
        rows.close()
        if count:
            self._db.execute("UPDATE state SET indexed = ?, created_at = ?", (last, moment))
        return count


def keep_indexed(history: sqlite3.Connection, file: Path) -> None:
    """Index what is recorded, until the process ends."""
    while True:
        try:
            index = HistoryIndex(history, file)
            try:
                while True:
                    if not index.add_new():
                        time.sleep(_PAUSE)
            finally:
                index.close()
        except sqlite3.DatabaseError as exc:
            if exc.sqlite_errorcode & 0xFF not in {sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB}:
                raise
            for ending in ("", "-wal", "-shm"):  # it holds nothing that the history lacks
                file.with_name(file.name + ending).unlink(missing_ok=True)
