"""``--scope-mode`` and ``--diff-base`` on ``--resume`` decide the resumed scope."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import TYPE_CHECKING

import pytest

from strix.core import runner
from strix.core.agents import AgentCoordinator
from strix.interface import cli_args, utils


if TYPE_CHECKING:
    from pathlib import Path


PREAMBLE = "The user is requesting a review of a Pull Request."
USER_INSTRUCTION = "look at auth"


def _git(repo: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=repo,
        check=True,
        capture_output=True,
    )


def _committed_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "code"
    repo.mkdir()
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "first")
    return repo


def _write_run(
    tmp_path: Path,
    repo: Path,
    *,
    diff_scope: dict[str, object] | None = None,
    scope_mode: str = "diff",
    diff_base: str = "origin/main",
) -> str:
    """A finished run whose record says it was diff-scoped over ``repo``."""
    name = "diffscoped_1234"
    run_dir = tmp_path / "strix_runs" / name
    (run_dir / ".state").mkdir(parents=True)
    instruction = f"{PREAMBLE}\n\n{USER_INSTRUCTION}" if diff_scope else USER_INSTRUCTION
    (run_dir / "run.json").write_text(
        json.dumps(
            {
                "run_name": name,
                "status": "completed",
                "start_time": "2026-10-11T09:00:00+00:00",
                "targets_info": [
                    {
                        "type": "local_code",
                        "details": {"target_path": str(repo), "workspace_subdir": "code"},
                        "original": str(repo),
                    }
                ],
                "instruction": instruction,
                "user_instruction": USER_INSTRUCTION,
                "scan_mode": "deep",
                "diff_scope": diff_scope or {"active": False, "mode": "full"},
                "scope_mode": scope_mode,
                "diff_base": diff_base,
            }
        ),
        encoding="utf-8",
    )
    (run_dir / ".state" / "agents.json").write_text("{}", encoding="utf-8")
    return name


def _resume(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *flags: str) -> object:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "--resume", "diffscoped_1234", *flags])
    return cli_args.parse_arguments()


def test_resume_with_full_scope_drops_the_recorded_diff_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``--scope-mode full`` widens a diff-scoped run instead of being ignored."""
    repo = _committed_repo(tmp_path)
    _write_run(tmp_path, repo, diff_scope={"active": True, "mode": "diff", "base": "HEAD"})

    args = _resume(tmp_path, monkeypatch, "--scope-mode", "full")

    assert args.diff_scope["active"] is False
    assert args.scope_mode == "full"
    # The diff-scope preamble described a scope this run no longer has.
    assert args.instruction == USER_INSTRUCTION


def test_resume_without_a_scope_flag_keeps_the_recorded_scope_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A plain resume cannot record ``auto`` next to an active diff scope."""
    repo = _committed_repo(tmp_path)
    _write_run(tmp_path, repo, diff_scope={"active": True, "mode": "diff", "base": "HEAD"})

    args = _resume(tmp_path, monkeypatch)

    assert args.diff_scope["active"] is True
    assert args.scope_mode == "diff"
    assert args.diff_base == "origin/main"


def test_resume_diff_base_resolves_the_diff_scope_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``--diff-base`` on a resume decides the base the resumed run compares against."""
    repo = _committed_repo(tmp_path)
    _write_run(tmp_path, repo, diff_scope={"active": True, "mode": "diff", "base": "origin/main"})

    args = _resume(tmp_path, monkeypatch, "--diff-base", "HEAD")

    assert args.diff_scope["active"] is True
    assert args.scope_mode == "diff"
    assert [scope["base_ref"] for scope in args.diff_scope["repos"]] == ["HEAD"]
    assert PREAMBLE in args.instruction


def test_resume_scope_that_cannot_be_resolved_is_an_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A scope the restored sources cannot support stops the resume, not widens it."""
    plain = tmp_path / "code"
    plain.mkdir()
    _write_run(tmp_path, plain, diff_scope=None, scope_mode="full", diff_base="origin/main")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys, "argv", ["strix", "-n", "--resume", "diffscoped_1234", "--scope-mode", "diff"]
    )
    with pytest.raises(SystemExit):
        cli_args.parse_arguments()

    assert "no Git repositories" in capsys.readouterr().err


def test_a_scope_change_carries_the_instruction_the_agents_will_get(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Recording the new scope is not enough: the restored agents replay their old task."""
    repo = _committed_repo(tmp_path)
    _write_run(tmp_path, repo, diff_scope={"active": True, "mode": "diff", "base": "origin/main"})

    args = _resume(tmp_path, monkeypatch, "--diff-base", "HEAD")

    assert args.resume_scope_instruction
    assert "Base reference: HEAD" in args.resume_scope_instruction


def test_widening_to_full_scope_withdraws_the_old_restrictions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A full-scope resume has no preamble of its own, so it says what no longer applies."""
    repo = _committed_repo(tmp_path)
    _write_run(tmp_path, repo, diff_scope={"active": True, "mode": "diff", "base": "HEAD"})

    args = _resume(tmp_path, monkeypatch, "--scope-mode", "full")

    assert args.resume_scope_instruction == utils.FULL_SCOPE_RESUME_NOTICE
    assert "no longer applies" in args.resume_scope_instruction


def test_a_plain_resume_sends_no_scope_instruction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _committed_repo(tmp_path)
    _write_run(tmp_path, repo, diff_scope={"active": True, "mode": "diff", "base": "HEAD"})

    assert _resume(tmp_path, monkeypatch).resume_scope_instruction is None


async def test_the_re_resolved_scope_reaches_every_live_agent() -> None:
    """The root and its running sub-agents get it; a finished agent is left alone."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None, task="scan")
    await coordinator.register("child", "Child", parent_id="root", task="sub")
    await coordinator.register("done", "Done", parent_id="root", task="sub")
    coordinator.statuses["done"] = "completed"

    delivered = await runner.deliver_resume_scope(
        coordinator, {"resume_scope_instruction": "Base reference: HEAD"}
    )

    assert delivered == 2
    for agent_id in ("root", "child"):
        mailbox = coordinator.runtimes[agent_id].mailbox
        assert [m["content"] for m in mailbox] == ["Base reference: HEAD"]
    assert coordinator.runtimes["done"].mailbox == []


async def test_a_scope_change_does_not_extend_a_paused_budget() -> None:
    """The notice is internal: it must not read as the operator approving more spend."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None, task="scan")
    extended: list[str] = []
    coordinator.set_budget_policy("stop")
    coordinator._budget_paused = True
    coordinator._extend_budget = lambda: extended.append("extended")

    delivered = await runner.deliver_resume_scope(
        coordinator, {"resume_scope_instruction": "Base reference: HEAD"}, root_id="root"
    )

    assert delivered == 1
    assert extended == []
    assert [m["content"] for m in coordinator.runtimes["root"].mailbox] == ["Base reference: HEAD"]


async def test_a_terminal_root_still_gets_the_new_scope() -> None:
    """A resume runs the root's loop anyway, so its saved status cannot drop the notice."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None, task="scan")
    await coordinator.register("child", "Child", parent_id="root", task="sub")
    await coordinator.set_status("root", "completed")
    await coordinator.set_status("child", "completed")
    delivered = await runner.deliver_resume_scope(
        coordinator, {"resume_scope_instruction": "Base reference: HEAD"}, root_id="root"
    )

    assert delivered == 1
    assert [m["content"] for m in coordinator.runtimes["root"].mailbox] == ["Base reference: HEAD"]
    assert coordinator.runtimes["child"].mailbox == []


def test_an_explicit_diff_resume_refuses_a_source_it_cannot_diff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Keeping the diff scope must not quietly leave a non-Git target unscanned."""
    repo = _committed_repo(tmp_path)
    plain = tmp_path / "notes"
    plain.mkdir()
    (plain / "app.py").write_text("print('hi')\n", encoding="utf-8")
    _write_run(tmp_path, repo)
    run_json = tmp_path / "strix_runs" / "diffscoped_1234" / "run.json"
    record = json.loads(run_json.read_text(encoding="utf-8"))
    record["targets_info"].append(
        {
            "type": "local_code",
            "details": {"target_path": str(plain), "workspace_subdir": "notes"},
            "original": str(plain),
        }
    )
    run_json.write_text(json.dumps(record), encoding="utf-8")

    with pytest.raises(SystemExit) as exit_info:
        _resume(tmp_path, monkeypatch, "--scope-mode", "diff", "--diff-base", "HEAD")

    assert exit_info.value.code == 2
    assert str(plain) in capsys.readouterr().err


class _RecordingSession:
    """The slice of a sandbox SDK session that staging touches."""

    def __init__(self) -> None:
        self.items: list[object] = []

    async def add_items(self, items: list[object]) -> None:
        self.items.extend(items)


async def test_a_finished_child_gets_the_scope_staged_without_waking() -> None:
    """A parked child must be left parked: no status change, no wake, no mailbox entry."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None, task="scan")
    await coordinator.register("child", "Child", parent_id="root", task="sub")
    session = _RecordingSession()
    await coordinator.attach_runtime("child", session=session)  # type: ignore[arg-type]
    await coordinator.set_status("child", "completed")
    runtime = coordinator.runtimes["child"]
    runtime.wake.clear()

    delivered = await runner.deliver_resume_scope(
        coordinator, {"resume_scope_instruction": "Base reference: HEAD"}, root_id="root"
    )

    assert delivered == 1
    # Parked, not woken: nothing queued, nothing started, nothing to spend.
    assert coordinator.statuses["child"] == "completed"
    assert runtime.mailbox == []
    assert runtime.wake.is_set() is False
    assert runtime.task is None
    assert coordinator.pending_counts.get("child") in (None, 0)
    # And the notice is in its session, ahead of whatever follow-up wakes it.
    assert len(session.items) == 1
    assert "Base reference: HEAD" in str(session.items[0])
