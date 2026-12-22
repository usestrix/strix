"""The operator's own status and notes for a run.

They are private: no agent, model or report sees them unless the operator
copies them into a message or includes them in an export. So they live under
``~/.strix``: a run directory can lie inside a source tree that agents mount.
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.interface.tui.backend.projection import sanitize_terminal_text
from strix.report.html_report import SCAN_NOTE
from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.report.state import ReportState

logger = logging.getLogger(__name__)

REVIEWS_DIR = Path.home() / ".strix" / "reviews"
MAX_NOTE_CHARS = 20_000
STATUS_LABELS = {
    "": "",
    "confirmed": "Confirmed",
    "false_positive": "False positive",
    "fixed": "Fixed",
}


class Review:
    """Loaded once the run has a folder. A file it cannot read is never overwritten."""

    def __init__(
        self, report_state: Callable[[], ReportState | None], changed: Callable[[], None]
    ) -> None:
        self._report_state = report_state
        self._changed = changed
        self._items: dict[str, dict[str, Any]] | None = None
        self.problem = ""
        self.version = 0
        """Changes with every save, so tabs need not compare all notes on each update."""

    def items(self) -> list[dict[str, Any]]:
        return list(self._load().values())

    def save(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Store one status and note, unless someone changed them since the caller saw them."""
        state = self._report_state()
        if state is None:
            raise ValueError("The scan has not started yet")
        items = self._load(again=True)
        if self.problem:
            raise RuntimeError(self.problem)
        item_id, status, note = (payload.get(key) for key in ("id", "status", "note"))
        if not isinstance(item_id, str) or (
            item_id != SCAN_NOTE
            and item_id not in items
            and all(report.get("id") != item_id for report in state.vulnerability_reports)
        ):
            raise ValueError("There is no such finding")
        if not isinstance(status, str) or status not in STATUS_LABELS:
            raise ValueError("Unknown status")
        if not isinstance(note, str) or len(note) > MAX_NOTE_CHARS:
            raise ValueError(f"A note can have at most {MAX_NOTE_CHARS} characters")
        revision = items.get(item_id, {}).get("revision", 0)
        if payload.get("revision") != revision:
            raise ValueError("Changed in another tab in the meantime")
        saved = {
            "id": item_id,
            "status": status,
            "note": sanitize_terminal_text(note),
            "revision": revision + 1,
        }
        updated = {**items, item_id: saved}
        # Small and rare enough to write here, so saves can never overtake each other.
        path = _path(state)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # The run directory is only there for someone who looks for a file by hand.
        document = {
            "version": 1,
            "run_dir": str(state.get_run_dir().resolve()),
            "items": list(updated.values()),
        }
        write_secret_text(path, json.dumps(document, indent=2))
        self._items = updated
        self.version += 1
        self._changed()
        return saved

    def for_report(self) -> dict[str, str]:
        """Markdown by finding id, for the reports' ``notes``."""
        notes: dict[str, str] = {}
        for item in self.items():
            status = STATUS_LABELS[item["status"]]
            parts = [f"**Status:** {status}" if status else "", item["note"].strip()]
            if text := "\n\n".join(part for part in parts if part):
                notes[item["id"]] = text
        return notes

    def _load(self, *, again: bool = False) -> dict[str, dict[str, Any]]:
        """``again`` also sees what another amberowl with this run open has saved."""
        if self._items is not None and (self.problem or not again):
            return self._items
        state = self._report_state()
        if state is None:
            return {}
        path = _path(state)
        items: dict[str, dict[str, Any]] = {}
        try:
            items = _parse(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, KeyError) as exc:
            logger.exception("could not read %s", path)
            items = self._items or {}
            self.problem = f"Your notes could not be read, so they cannot be changed: {path}: {exc}"
        if items != self._items:
            self._items = items
            self.version += 1
            if again:
                self._changed()
        return items


def _path(state: ReportState) -> Path:
    """One file per run. A new run that reuses the name of a deleted one starts empty."""
    identity = f"{state.get_run_dir().resolve()}\n{state.run_record.get('start_time')}"
    digest = hashlib.sha256(identity.encode()).hexdigest()[:32]
    return REVIEWS_DIR / f"{digest}.json"


def _parse(text: str) -> dict[str, dict[str, Any]]:
    document = json.loads(text)
    if document["version"] != 1:
        raise ValueError(f"unknown version {document['version']}")
    items: dict[str, dict[str, Any]] = {}
    for raw in document["items"]:
        item = {key: raw[key] for key in ("id", "status", "note", "revision")}
        if (
            not all(isinstance(item[key], str) for key in ("id", "status", "note"))
            or not isinstance(item["revision"], int)
            or item["status"] not in STATUS_LABELS
        ):
            raise ValueError("an entry is damaged")
        items[item["id"]] = item
    return items
