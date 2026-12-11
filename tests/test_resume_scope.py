"""``--scope-mode`` and ``--diff-base`` on ``--resume`` decide the resumed scope."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import TYPE_CHECKING, Any

import pytest
from agents import RunConfig

from strix.core import execution, runner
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

    def close(self) -> None:
        pass


class _Respawn:
    """Respawns a saved run's children, stopping each at its first cycle."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.opened: dict[str, _RecordingSession] = {}
        self.coordinator = AgentCoordinator()
        self.sessions_to_close: list[Any] = []
        self.db_path = tmp_path / "agents.db"

        def _open(agent_id: str, _path: Path) -> _RecordingSession:
            session = _RecordingSession()
            self.opened[agent_id] = session
            return session

        async def _run_agent_loop(**_kwargs: Any) -> None:
            # The cycle itself is not what these tests are about: the loop's own
            # drain is driven directly, in the order the loop performs it.
            return

        async def _notify_parent_on_exit(_coordinator: Any, _agent_id: str) -> None:
            return

        monkeypatch.setattr(execution, "open_agent_session", _open)
        monkeypatch.setattr(execution, "run_agent_loop", _run_agent_loop)
        monkeypatch.setattr(execution, "_notify_parent_on_exit", _notify_parent_on_exit)

    async def register_finished_child(self) -> None:
        await self.coordinator.register("root", "Root Agent", parent_id=None, task="scan")
        await self.coordinator.register("done", "Done", parent_id="root", task="sub")
        await self.coordinator.set_status("done", "completed")
        self.coordinator.runtimes["done"].wake.clear()

    async def respawn(self, *, interactive: bool, notice: dict[str, Any] | None) -> None:
        await execution.respawn_subagents(
            coordinator=self.coordinator,
            factory=lambda **_kwargs: "agent",
            agents_db_path=self.db_path,
            sessions_to_close=self.sessions_to_close,
            run_config=RunConfig(model="main"),
            max_turns=5,
            interactive=interactive,
            parent_ctx={"agent_id": "root"},
            root_id="root",
            deferred_notice=notice,
        )

    async def settle(self, agent_id: str) -> None:
        task = self.coordinator.runtimes[agent_id].task
        assert task is not None
        await task


SCOPE_NOTICE = {
    "from": "system",
    "type": "scope_change",
    "priority": "high",
    "content": "Base reference: HEAD",
}


async def test_a_finished_child_is_left_parked_for_the_respawn() -> None:
    """Deliver has no session to write to yet, so it must not wake or start anything."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None, task="scan")
    await coordinator.register("child", "Child", parent_id="root", task="sub")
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


async def test_an_interactive_respawn_gives_the_new_scope_to_the_childs_next_cycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A finished child is reopened for a follow-up, and must not replay the old scope."""
    respawn = _Respawn(tmp_path, monkeypatch)
    await respawn.register_finished_child()

    await respawn.respawn(interactive=True, notice=SCOPE_NOTICE)
    await respawn.settle("done")
    # Parked and unwritten until the drain that precedes its next cycle.
    assert respawn.coordinator.statuses["done"] == "completed"
    assert respawn.opened["done"].items == []

    await respawn.coordinator.consume_pending("done")

    staged = respawn.opened["done"].items
    assert len(staged) == 1
    assert "Base reference: HEAD" in str(staged[0])
    # And still parked: no status change, no queued message, no wake, nothing to spend.
    runtime = respawn.coordinator.runtimes["done"]
    assert respawn.coordinator.statuses["done"] == "completed"
    assert runtime.mailbox == []
    assert runtime.wake.is_set() is False
    assert respawn.coordinator.pending_counts.get("done") in (None, 0)


async def test_a_message_queued_before_the_resume_cannot_outrank_the_new_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The last instruction a child replays is the one it follows, so order matters."""
    respawn = _Respawn(tmp_path, monkeypatch)
    await respawn.register_finished_child()
    # What the saved run left waiting for this child when it stopped.
    respawn.coordinator.runtimes["done"].mailbox.append(
        {"from": "system", "type": "scope_change", "content": "Base reference: origin/main"}
    )

    await respawn.respawn(interactive=True, notice=SCOPE_NOTICE)
    await respawn.settle("done")
    await respawn.coordinator.consume_pending("done")

    replayed = [str(item) for item in respawn.opened["done"].items]
    assert len(replayed) == 2
    assert "origin/main" in replayed[0]
    assert "Base reference: HEAD" in replayed[1]


async def test_a_headless_respawn_leaves_a_finished_child_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No follow-up can arrive headless, so the child is not reopened or written to."""
    respawn = _Respawn(tmp_path, monkeypatch)
    await respawn.register_finished_child()

    await respawn.respawn(interactive=False, notice=SCOPE_NOTICE)

    assert "done" not in respawn.opened
    assert respawn.coordinator.runtimes["done"].deferred_notices == []
    runtime = respawn.coordinator.runtimes["done"]
    assert respawn.coordinator.statuses["done"] == "completed"
    assert runtime.task is None
    assert runtime.mailbox == []
    assert runtime.wake.is_set() is False


async def test_a_deferred_notice_survives_a_saved_run() -> None:
    """A parked child that never drains must not lose the scope the run records."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None, task="scan")
    await coordinator.register("done", "Done", parent_id="root", task="sub")
    # Queued before the resume, and the notice held for the drain that never came.
    coordinator.runtimes["done"].mailbox.append(
        {"from": "system", "type": "scope_change", "content": "Base reference: origin/main"}
    )
    await coordinator.defer_notice("done", SCOPE_NOTICE)

    resumed = AgentCoordinator()
    await resumed.restore(await coordinator.snapshot())
    session = _RecordingSession()
    await resumed.attach_runtime("done", session=session)  # type: ignore[arg-type]

    await resumed.consume_pending("done")

    replayed = [str(item) for item in session.items]
    assert len(replayed) == 2
    assert "origin/main" in replayed[0]
    assert "Base reference: HEAD" in replayed[1]
