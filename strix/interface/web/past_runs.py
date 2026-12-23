"""An earlier scan, shown read-only in a tab of its own.

A tab names the scan it wants when it connects. It then gets a controller that was filled
from the files of that run, so nothing of the scan that this process runs is touched.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
from typing import TYPE_CHECKING, Any

from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.paths import runs_base_dir, runtime_state_dir, stored_run_dirs
from strix.core.retest import RETEST_FILENAME, as_list, as_mapping
from strix.interface.tui.backend.controller import TuiController
from strix.interface.tui.backend.live_view import TuiLiveView
from strix.interface.web.client import EXPORT_COMMAND, TEMPLATES_COMMAND, TabController
from strix.interface.web.export import ReportExport
from strix.interface.web.findings import with_details
from strix.interface.web.leads import build_leads, without_secrets
from strix.interface.web.retest import PLACE_FIELDS, RESULT_FIELDS, check_rows
from strix.interface.web.review import Review
from strix.report.state import ReportState


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from strix.interface.web.sign_in_again import SignInAgain

logger = logging.getLogger(__name__)

_COMMANDS = frozenset({"review.save", "runs.list", EXPORT_COMMAND, TEMPLATES_COMMAND})
_ACTIVE = frozenset({"running", "waiting", "budget_paused"})


class PastRun:
    """One stored scan, loaded once and shared by the tabs that show it."""

    def __init__(self, run_dir: Path, changed: Callable[[], None]) -> None:
        name = run_dir.name
        state = ReportState(name, run_dir=run_dir)
        state.hydrate_from_run_dir()
        view = TuiLiveView()
        view.hydrate_from_run_dir(run_dir)
        for agent in view.agents.values():
            if agent.get("status") in _ACTIVE:
                agent["status"] = "stopped"
        self.name = name
        self.run_dir = run_dir
        self.controller = TuiController(
            _stored_args(state.run_record), live_view=view, report_state=state
        )
        self.controller.scan_state = str(state.run_record.get("status") or "unknown")
        self.controller.set_change_callback(changed)
        self.review = Review(lambda: state, changed)
        self.export = ReportExport(lambda: state, self.review)
        self._unreadable: list[str] = []
        self.leads = self._stored_leads(runtime_state_dir(run_dir))
        self.retest = self._stored_retest(run_dir)
        # Once, because every update of the running scan asks for them again.
        self.findings = [
            with_details(item) for item in self.controller.collection("vulnerabilities")
        ]
        self.problem = ""
        if self._unreadable:
            names = ", ".join(self._unreadable)
            self.problem = (
                f"These files of the scan cannot be read, so something is missing: {names}"
            )

    def _read(self, path: Path) -> Any:
        """Damaged files are left alone: only the scan itself may set them aside."""
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError, RecursionError):
            logger.exception("could not read %s", path)
            self._unreadable.append(path.name)
            return None

    def _stored_leads(self, state_dir: Path) -> list[dict[str, Any]]:
        coverage = as_mapping(self._read(state_dir / "coverage.json")) or {}
        leads = build_leads(
            [
                entry
                for entry in _entries(self._read(state_dir / "authz_matrix.json"))
                if _known(entry)
            ],
            [
                entry
                for entry in _entries(self._read(state_dir / "anomalies.json"))
                if _known(entry)
            ],
            [
                {**row, "entry_id": entry_id}
                for entry_id, raw in coverage.items()
                if (row := as_mapping(raw)) is not None
            ],
        )
        return sorted(leads, key=lambda lead: str(lead.get("tested_at")))

    def _stored_retest(self, run_dir: Path) -> list[dict[str, Any]]:
        """Without the place of each finding, which only the scan itself knew."""
        document = as_mapping(self._read(run_dir / RETEST_FILENAME)) or {}
        rows = [
            {
                "id": str(row.get("id")),
                **without_secrets(
                    {name: str(row.get(name) or "") for name in (*RESULT_FIELDS, *PLACE_FIELDS)}
                ),
            }
            for row in _entries(document.get("findings"))
        ]
        return [*rows, *check_rows(document)]


def _stored_args(record: dict[str, Any]) -> argparse.Namespace:
    return argparse.Namespace(
        needs_setup=False,
        targets_info=as_list(record.get("targets_info")),
        instruction=record.get("user_instruction"),
        scan_mode=record.get("scan_mode") or "deep",
        max_budget_usd=None,
        max_turns=DEFAULT_MAX_TURNS,
        scope_mode=record.get("scope_mode") or "auto",
        diff_base=None,
    )


def _entries(data: Any) -> list[dict[str, Any]]:
    return [entry for entry in map(as_mapping, as_list(data)) if entry is not None]


def _known(entry: dict[str, Any]) -> bool:
    return isinstance(entry.get("request_id"), str)


def _refuse() -> None:
    raise ValueError("This scan is only shown, not running")


class PastTab(TabController):
    """Notes and reports work as in a running scan, everything else is refused."""

    def __init__(
        self,
        run: PastRun,
        sign_in: SignInAgain,
        is_stopping: Callable[[], bool],
        *,
        current_run: Callable[[], str],
        needs_someone: Callable[[], bool],
        on_start_page: Callable[[], bool],
    ) -> None:
        super().__init__(
            run.controller,
            run.review,
            run.export,
            sign_in,
            None,
            is_stopping,
            close_run=_refuse,
            current_run=current_run,
        )
        self._run = run
        self._needs_someone = needs_someone
        self._on_start_page = on_start_page

    def snapshot(self) -> dict[str, Any]:
        return {
            **super().snapshot(),
            "past": self._run.name,
            "current_needs_you": self._needs_someone(),
            "unfinished": self._controller.scan_state != "completed",
            "on_start_page": self._on_start_page(),
            # Both belong to the scan that runs now.
            "sign_in": None,
            "model": "",
            "error": self._run.problem,
        }

    def collection(self, name: str) -> list[dict[str, Any]]:
        if name == "vulnerabilities":
            return self._run.findings
        if name == "leads":
            return self._run.leads
        if name == "retest":
            return self._run.retest
        return super().collection(name)

    async def handle(self, command: str, payload: dict[str, Any]) -> dict[str, Any]:
        if command not in _COMMANDS:
            _refuse()
        return await super().handle(command, payload)


class PastRuns:
    """Loads each scan once for all tabs that show it, and again after the last one closed."""

    def __init__(self, changed: Callable[[], None]) -> None:
        self._changed = changed
        # By folder: the start page can move on to one that has a scan of the same name.
        self._open: dict[Path, tuple[PastRun, int]] = {}
        self._lock = asyncio.Lock()

    async def open(self, name: str) -> PastRun:
        async with self._lock:
            # Only the name of a stored scan: never a path that a page made up.
            run_dir = {path.name: path for path in stored_run_dirs(runs_base_dir())}.get(name)
            if run_dir is None:
                raise LookupError("There is no such scan in this folder")
            run, tabs = self._open.get(run_dir, (None, 0))
            if run is None:
                # A long scan takes a moment to read, which must not hold up the running one.
                run = await asyncio.to_thread(PastRun, run_dir, self._changed)
            self._open[run_dir] = (run, tabs + 1)
            return run

    def close(self, run: PastRun) -> None:
        _, tabs = self._open.pop(run.run_dir)
        if tabs > 1:
            self._open[run.run_dir] = (run, tabs - 1)

    def exports(self) -> list[ReportExport]:
        return [run.export for run, _ in self._open.values()]


__all__ = ["PastRun", "PastRuns", "PastTab"]
