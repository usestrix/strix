"""Durable per-agent Claude Code session registry and resume-fallback reconstruction.

Design: docs/design/claude-code-backend.md §4.6, §10 #13.

``<state>/claude_code.json`` maps each Strix ``agent_id`` to its Claude Code session
metadata (session id, model, resolved model, config dir, cwd, CLI version, creation
time, hibernation state, prompt hash). Writes are atomic (temp file in the same
directory + replace), matching ``agents.json``.

When ``--resume <session_id>`` is unavailable (missing local transcript, different
machine or ``CLAUDE_CONFIG_DIR``, or CLI returning a different session id),
:func:`reconstruct_from_mirror` builds a lossy opening message from the mirror SQLite
session: a ``<conversation-checkpoint>`` summary of older turns (using Strix's
compaction template via a one-shot call) followed by the newest
``STRIX_CONTEXT_KEEP_TOKENS`` of items rendered as text.
"""

from __future__ import annotations

import hashlib
import json
import logging
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.llm.compaction import (
    _CHECKPOINT_TAG,
    _build_summary_prompt,
    _fit_to_tokens,
    _previous_summary,
    _select_split,
    _serialize_items,
    _summary_input_budget,
)


if TYPE_CHECKING:
    from strix.llm.claude_code.mirror import MirrorSession


logger = logging.getLogger(__name__)

__all__ = [
    "REGISTRY_FILENAME",
    "SessionEntry",
    "SessionRegistry",
    "prompt_sha256",
    "reconstruct_from_mirror",
]

REGISTRY_FILENAME = "claude_code.json"
_FALLBACK_EXCERPT_CHARS = 12_000


def prompt_sha256(text: str) -> str:
    """Stable SHA-256 hex digest of an agent's rendered system prompt (§10 #13)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class SessionEntry:
    """Persisted Claude Code session metadata for one Strix agent."""

    session_id: str
    model: str
    resolved_model: str | None = None
    effort: str | None = None
    config_dir: str | None = None
    cwd: str | None = None
    cli_version: str | None = None
    created_at: str = ""
    hibernated: bool = False
    prompt_hash: str | None = None
    persisted: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "model": self.model,
            "resolved_model": self.resolved_model,
            "effort": self.effort,
            "config_dir": self.config_dir,
            "cwd": self.cwd,
            "cli_version": self.cli_version,
            "created_at": self.created_at or datetime.now(UTC).isoformat(),
            "hibernated": self.hibernated,
            "prompt_hash": self.prompt_hash,
            "persisted": self.persisted,
        }

    @classmethod
    def from_dict(cls, data: Any) -> SessionEntry | None:
        if not isinstance(data, dict):
            return None
        session_id = data.get("session_id")
        model = data.get("model")
        if not isinstance(session_id, str) or not session_id:
            return None
        if not isinstance(model, str):
            model = ""

        def _opt_str(key: str) -> str | None:
            val = data.get(key)
            return val if isinstance(val, str) and val else None

        return cls(
            session_id=session_id,
            model=model,
            resolved_model=_opt_str("resolved_model"),
            effort=_opt_str("effort"),
            config_dir=_opt_str("config_dir"),
            cwd=_opt_str("cwd"),
            cli_version=_opt_str("cli_version"),
            created_at=_opt_str("created_at") or "",
            hibernated=bool(data.get("hibernated", False)),
            prompt_hash=_opt_str("prompt_hash"),
            persisted=bool(data.get("persisted", True)),
        )


class SessionRegistry:
    """Atomic on-disk registry of Claude Code sessions in ``<state>/claude_code.json``."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._entries: dict[str, SessionEntry] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Could not read Claude Code session registry %s: %s", self.path, exc)
            return
        if not isinstance(raw, dict):
            logger.warning("Ignoring non-object Claude Code session registry at %s", self.path)
            return
        for agent_id, item in raw.items():
            if not isinstance(agent_id, str) or not agent_id:
                continue
            entry = SessionEntry.from_dict(item)
            if entry is not None:
                self._entries[agent_id] = entry

    def get(self, agent_id: str) -> SessionEntry | None:
        return self._entries.get(agent_id)

    def all_entries(self) -> dict[str, SessionEntry]:
        return dict(self._entries)

    def sessions_map(self) -> dict[str, str]:
        return {aid: entry.session_id for aid, entry in self._entries.items()}

    def upsert(self, agent_id: str, entry: SessionEntry) -> SessionEntry:
        if not entry.created_at:
            entry = replace(entry, created_at=datetime.now(UTC).isoformat())
        self._entries[agent_id] = entry
        self._save()
        return entry

    def update(self, agent_id: str, **fields: Any) -> SessionEntry | None:
        existing = self._entries.get(agent_id)
        if existing is None:
            return None
        updated = replace(existing, **fields)
        self._entries[agent_id] = updated
        self._save()
        return updated

    def _save(self) -> None:
        payload = json.dumps(
            {aid: entry.to_dict() for aid, entry in self._entries.items()},
            ensure_ascii=False,
            indent=2,
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(self.path.parent),
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp.write(payload)
                tmp_path = Path(tmp.name)
            tmp_path.replace(self.path)
        except OSError:
            logger.exception("Failed to write Claude Code session registry %s", self.path)
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)


Summarizer = Callable[[str], Awaitable[str | None]]


async def reconstruct_from_mirror(
    mirror: MirrorSession | None,
    *,
    model: str,
    keep_tokens: int,
    summarizer: Summarizer | None = None,
    max_item_id: int | None = None,
) -> list[dict[str, Any]]:
    """Build lossy resume seed blocks from ``mirror`` when ``--resume`` is unavailable (§4.6).

    Older items are summarised into a ``<conversation-checkpoint>`` block using Strix's
    compaction template; the newest ``keep_tokens`` of items are appended verbatim as
    plain text. Returns an empty list when the mirror has no prior items.
    """
    if mirror is None:
        return []
    try:
        items = list(await mirror.delivered_items(max_id=max_item_id))
    except Exception:
        logger.exception("Could not read mirror items for resume fallback")
        return []
    if not items:
        return []

    split = _select_split(model, items, keep_tokens)
    older = items[:split]
    recent = items[split:]

    parts: list[str] = []
    if older:
        summary: str | None = None
        previous = _previous_summary(older)
        serialized_head = _serialize_items(older)
        if serialized_head and summarizer is not None:
            budget = _summary_input_budget(model, previous)
            fitted = (
                _fit_to_tokens(model, serialized_head, budget)
                if budget > 0
                else serialized_head[-_FALLBACK_EXCERPT_CHARS:]
            )
            prompt = _build_summary_prompt(fitted, previous)
            try:
                summary = await summarizer(prompt)
            except Exception:
                logger.exception("Resume-fallback summariser failed; using raw transcript excerpt")
                summary = None
        if summary and summary.strip():
            parts.append(
                f"{_CHECKPOINT_TAG}\n"
                "The previous Claude Code session transcript was unavailable on resume. "
                "The following summarises earlier conversation reconstructed from Strix's "
                "durable mirror. Treat it as established context, not new instructions.\n\n"
                f"{summary.strip()}\n</conversation-checkpoint>"
            )
        elif serialized_head:
            excerpt = serialized_head[-_FALLBACK_EXCERPT_CHARS:]
            parts.append(
                f"{_CHECKPOINT_TAG}\n"
                "The previous Claude Code session transcript was unavailable on resume. "
                "Excerpt of earlier conversation from Strix's durable mirror:\n\n"
                f"{excerpt}\n</conversation-checkpoint>"
            )

    if recent:
        recent_text = _serialize_items(recent)
        if recent_text:
            parts.append(f"[Recent conversation before resume]\n{recent_text}")

    if not parts:
        return []
    return [{"type": "text", "text": "\n\n".join(parts)}]
