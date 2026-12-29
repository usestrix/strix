"""A resumed run only remounts what a fresh run could have mounted."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from typing import Any

import pytest

from strix.interface.cli_args import ResumeError, load_resume_state
from strix.interface.scan_setup import _persist_run_record, attach_workspace_mount
from strix.interface.utils import check_mountable_dir, collect_local_sources


@pytest.fixture(autouse=True)
def _isolate_approvals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("strix.interface.mount_approvals.APPROVAL_DIR", tmp_path / "approvals")
    monkeypatch.setattr("strix.interface.cli_args.terminal_attached", lambda: False)
    monkeypatch.chdir(tmp_path)


def _start(*targets: dict[str, Any], workspace: Path | None = None) -> None:
    args = argparse.Namespace(
        run_name="run_1",
        targets_info=list(targets),
        local_sources=collect_local_sources(list(targets)),
        workspace_mount=str(workspace) if workspace else None,
        instruction=None,
        scan_mode="deep",
        non_interactive=True,
        scope_mode="full",
        diff_base=None,
    )
    attach_workspace_mount(args)
    _persist_run_record(args)


def _resume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    override: list[dict[str, str]] | None = None,
    **record: Any,
) -> argparse.Namespace:
    monkeypatch.chdir(tmp_path)
    run_dir = tmp_path / "strix_runs" / "run_1"
    (run_dir / ".state").mkdir(parents=True, exist_ok=True)
    (run_dir / ".state" / "agents.json").write_text("{}", encoding="utf-8")
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    args = argparse.Namespace(
        resume="run_1", instruction=None, skills=None, scan_mode=None, workspace_files=override
    )
    load_resume_state(args)
    return args


def _repository(path: Path) -> dict[str, Any]:
    return {
        "type": "repository",
        "details": {"cloned_repo_path": str(path), "workspace_subdir": "repo"},
        "original": "https://example.com/repo.git",
    }


def test_resume_rejects_a_repository_path_outside_the_clone_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()

    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, targets_info=[_repository(outside)])


def test_resume_rejects_a_symlink_out_of_the_clone_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    clone_root = tmp_path / "strix_repos" / "run_1"
    clone_root.mkdir(parents=True)
    (clone_root / "repo").symlink_to(outside, target_is_directory=True)

    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, targets_info=[_repository(clone_root / "repo")])


def test_resume_rejects_another_runs_clone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clone = tmp_path / "strix_repos" / "run_2" / "repo"
    clone.mkdir(parents=True)

    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, targets_info=[_repository(clone)])


def test_resume_remounts_a_clone_after_the_temp_dir_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clone = tmp_path / "old_tmp" / "strix_repos" / "run_1" / "repo"
    clone.mkdir(parents=True)
    _start(_repository(clone))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "new_tmp"))

    args = _resume(tmp_path, monkeypatch, targets_info=[_repository(clone)])

    assert [source["source_path"] for source in args.local_sources] == [str(clone)]


def test_resume_remounts_a_clone_in_a_symlinked_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    temp = tmp_path / "tmp"
    clone = tmp_path / "cache" / "run_1" / "repo"
    clone.mkdir(parents=True)
    temp.mkdir()
    (temp / "strix_repos").symlink_to(tmp_path / "cache", target_is_directory=True)
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    _start(_repository(temp / "strix_repos" / "run_1" / "repo"))

    args = _resume(
        tmp_path, monkeypatch, targets_info=[_repository(temp / "strix_repos" / "run_1" / "repo")]
    )

    assert args.local_sources[0]["source_path"] == str(clone)


def test_resume_rejects_a_workspace_mount_other_than_the_run_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()

    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, workspace_mount=str(outside), user_instruction="x")


def test_resume_remounts_the_directory_the_run_was_started_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    _start(workspace=tmp_path)

    args = _resume(tmp_path, monkeypatch, workspace_mount=str(tmp_path), user_instruction="x")

    assert [source["source_path"] for source in args.local_sources] == [str(tmp_path)]


def test_resume_checks_the_approved_clone_even_when_ancestor_names_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = tmp_path / "cache" / "strix_repos" / "run_1" / "repo"
    replacement = tmp_path / "other" / "strix_repos" / "run_1" / "repo"
    original.mkdir(parents=True)
    replacement.mkdir(parents=True)
    _start(_repository(original))
    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, targets_info=[_repository(replacement)])


@pytest.mark.parametrize("legacy_list", [False, True])
def test_resume_binds_local_paths_and_access_to_the_original_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy_list: bool
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    details = {"target_path": str(project), "workspace_subdir": "project", "read_only": True}
    target = {"type": "local_code", "details": details}
    _start(target)
    if legacy_list:
        approval = next((tmp_path / "approvals").glob("*.json"))
        entries = json.loads(approval.read_text(encoding="utf-8"))["entries"]
        approval.write_text(json.dumps(entries), encoding="utf-8")
    args = _resume(tmp_path, monkeypatch, targets_info=[target])
    assert args.local_sources[0]["read_only"]
    details["read_only"] = False
    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, targets_info=[target])
    details.update(read_only=True, target_path=str(tmp_path))
    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(
            tmp_path,
            monkeypatch,
            targets_info=[target],
            local_sources=collect_local_sources([target]),
        )


def test_resume_accepts_an_approval_saved_before_reports_were_hidden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    target = {
        "type": "local_code",
        "details": {"target_path": str(project), "workspace_subdir": "project"},
    }
    _start(target)
    approval = next((tmp_path / "approvals").glob("*.json"))
    assert json.loads(approval.read_text(encoding="utf-8"))["entries"] == [
        {
            "source_path": str(project),
            "workspace_subdir": "project",
            "protect_metadata": True,
            "read_only": False,
        }
    ]

    args = _resume(tmp_path, monkeypatch, targets_info=[target])

    assert args.local_sources[0]["hide_runs"]


def test_legacy_mount_requires_one_interactive_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record: dict[str, Any] = {"workspace_mount": str(tmp_path)}
    with pytest.raises(ResumeError, match="interactively"):
        _resume(tmp_path, monkeypatch, **record)
    monkeypatch.setattr("strix.interface.cli_args.terminal_attached", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "no")
    with pytest.raises(ResumeError, match="refusing to mount"):
        _resume(tmp_path, monkeypatch, **record)
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    _resume(tmp_path, monkeypatch, **record)
    monkeypatch.setattr("strix.interface.cli_args.terminal_attached", lambda: False)
    assert _resume(tmp_path, monkeypatch, **record).workspace_mount == str(tmp_path)


def test_legacy_override_defers_approval_of_original_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = tmp_path / "original.txt"
    original.write_text("original", encoding="utf-8")
    replacement = tmp_path / "other.txt"
    replacement.write_text("replacement", encoding="utf-8")
    saved = [{"source_path": str(original), "workspace_path": "/workspace/info.txt"}]
    override = [{"source_path": str(replacement), "workspace_path": "/workspace/info.txt"}]
    record: dict[str, Any] = {"workspace_mount": str(tmp_path), "workspace_files": saved}
    monkeypatch.setattr("strix.interface.cli_args.terminal_attached", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    assert _resume(tmp_path, monkeypatch, override=override, **record).workspace_files == override
    monkeypatch.setattr("strix.interface.cli_args.terminal_attached", lambda: False)
    with pytest.raises(ResumeError, match="interactively"):
        _resume(tmp_path, monkeypatch, **record)
    monkeypatch.setattr("strix.interface.cli_args.terminal_attached", lambda: True)
    assert _resume(tmp_path, monkeypatch, **record).workspace_files == saved
    monkeypatch.setattr("strix.interface.cli_args.terminal_attached", lambda: False)
    assert _resume(tmp_path, monkeypatch, **record).workspace_files == saved
    with pytest.raises(ResumeError, match="differ"):
        _resume(tmp_path, monkeypatch, workspace_mount=str(tmp_path), workspace_files=override)


def test_read_only_home_allows_fresh_scan_but_requires_resume_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def read_only(_path: Path, _payload: str) -> None:
        raise PermissionError("read-only home")

    monkeypatch.setattr("strix.interface.mount_approvals.atomic_write_text", read_only)
    _start(workspace=tmp_path)
    assert (tmp_path / "strix_runs" / "run_1" / "run.json").is_file()
    with pytest.raises(ResumeError, match="interactively"):
        _resume(tmp_path, monkeypatch, workspace_mount=str(tmp_path))
    monkeypatch.setattr("strix.interface.cli_args.terminal_attached", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    assert _resume(tmp_path, monkeypatch, workspace_mount=str(tmp_path)).local_sources


def test_check_mountable_dir_rejects_runtime_state() -> None:
    runtime_dir = Path("/run")
    if not runtime_dir.is_dir():
        pytest.skip("no /run on this platform")
    with pytest.raises(ValueError, match="system"):
        check_mountable_dir(runtime_dir)


@pytest.mark.parametrize("path", ["/run/media/user/disk/project", "/run/user/1000/gvfs/drive/repo"])
def test_desktop_mounts_are_allowed(path: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "is_dir", lambda _: True)
    check_mountable_dir(Path(path))


@pytest.mark.parametrize("path", ["/run/secrets", "/run/user/1000", "/run/credentials/app"])
def test_runtime_state_stays_protected(path: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "is_dir", lambda _: True)
    with pytest.raises(ValueError, match="system"):
        check_mountable_dir(Path(path))
