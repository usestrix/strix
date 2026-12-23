"""Uncrackable benchmark isolation, acquisition, accounting, and evaluation tests."""

from __future__ import annotations

import importlib.util
import io
import json
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[1]


def load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(
        f"uncrackable_{name}", ROOT / "benchmarks/uncrackable" / f"{name}.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


driver, acquire, report = load("run_ab"), load("acquire"), load("report")


def apk_fixture() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", "fixture")
        archive.writestr("classes.dex", "fixture")
    return buffer.getvalue()


def test_acquisition_ignores_macos_metadata_and_never_extracts_paths() -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("../../input.apk", apk_fixture())
        archive.writestr("__MACOSX/._input.apk", b"metadata")
    blob, member = acquire.apk_bytes(buffer.getvalue(), zipped=True)
    assert blob == apk_fixture() and member == "../../input.apk"


def test_acquisition_rejects_ambiguous_and_invalid_apks() -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("a.apk", apk_fixture())
        archive.writestr("b.apk", apk_fixture())
    with pytest.raises(ValueError, match="exactly one"):
        acquire.apk_bytes(buffer.getvalue(), zipped=True)
    with pytest.raises(zipfile.BadZipFile):
        acquire.apk_bytes(b"not an APK", zipped=False)


def test_trial_is_apk_only_and_instructions_allow_installation(tmp_path: Path) -> None:
    apk = tmp_path / "original.apk"
    apk.write_bytes(apk_fixture())
    config = tmp_path / "config.json"
    config.write_text('{"env": {}}')
    directory = tmp_path / "trial"
    driver.prepare_trial(directory, apk, "Only this challenge", config)
    assert [p.name for p in (directory / "target").iterdir()] == ["input.apk"]
    assert not list((directory / "skills").iterdir())
    assert (directory / "cli-config.json").stat().st_mode & 0o777 == 0o600
    prompt = (directory / "instructions.md").read_text()
    assert "install" in prompt and "walkthroughs" in prompt and "UNVERIFIED" in prompt
    assert "Only this challenge" in prompt
    assert "Do not install" not in prompt
    with pytest.raises(FileExistsError):
        driver.prepare_trial(directory, apk, "again", config)


def test_stock_command_has_no_android_guidance_and_imports_frozen_code(tmp_path: Path) -> None:
    a = driver.build_command(tmp_path, "A", tmp_path / "A", 5, 80)
    b = driver.build_command(tmp_path, "B", tmp_path / "B", 5, 80)
    assert a[-2:] == ["--skills", "android_static,jadx"]
    assert "--skills" not in b
    assert "is_relative_to" in b[2]
    a[3] = b[3]
    assert a[:-2] == b


@pytest.mark.parametrize("spent", [None, float("nan"), float("inf"), -1, True])
def test_unknown_spend_halts(spent: Any) -> None:
    assert "unknown" in driver.spend_gate({"llm_usage": {"cost": spent}}, 0, 50, 5)


def test_budget_gate_counts_overshoot() -> None:
    assert driver.spend_gate({"llm_usage": {"cost": 5.1}}, 40, 50, 5)
    assert driver.spend_gate({"llm_usage": {"cost": 5}}, 40, 50, 5) is None


def test_resource_gate_does_not_start_probes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        driver.subprocess,
        "check_output",
        lambda *_a, **_k: json.dumps(
            {"NCPU": 2, "MemTotal": 2 * 1024**3, "ContainersRunning": 10, "Architecture": "arm64"}
        ),
    )
    with pytest.raises(ValueError, match="4 CPUs and 8 GiB"):
        driver.preflight({"A": "jadx", "B": "baseline"})


def test_image_mapping_matches_plan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        driver.subprocess,
        "check_output",
        lambda *_a, **_k: json.dumps(
            {"NCPU": 8, "MemTotal": 16 * 1024**3, "ContainersRunning": 0, "Architecture": "arm64"}
        ),
    )

    def verify(images: dict[str, str]) -> dict[str, Any]:
        assert images == {"A": "stock", "B": "jadx"}
        return {"A": {"Id": "stock-id"}, "B": {"Id": "jadx-id"}}

    monkeypatch.setattr(driver.common, "verify_images", verify)
    checked = driver.preflight({"A": "jadx", "B": "stock"})
    assert checked["images"]["A"]["Id"] == "jadx-id"


@pytest.fixture
def snapshot_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Snapshot tests must not depend on the developer's current branch or edits."""
    repo = tmp_path / "repo"
    (repo / "strix").mkdir(parents=True)
    (repo / "strix/__init__.py").write_text("")
    commands = [
        ["git", "init", "-q"],
        ["git", "add", "."],
        [
            "git",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.test",
            "commit",
            "-qm",
            "fixture base",
        ],
    ]
    for command in commands:
        subprocess.run(command, cwd=repo, check=True, capture_output=True)  # noqa: S603
    for relative in driver.TREATMENT_FILES:
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, path)
    monkeypatch.setattr(driver, "ROOT", repo)
    return repo


def test_snapshots_include_only_declared_untracked_treatment(
    tmp_path: Path, snapshot_repo: Path
) -> None:
    assert snapshot_repo.is_dir()
    snapshots = driver.snapshot_code(tmp_path, "HEAD")
    assert set(snapshots["treatment_diff"]) == set(driver.TREATMENT_FILES)
    assert not (Path(snapshots["B"]["directory"]) / "strix/skills/tooling/jadx.md").exists()
    assert not (Path(snapshots["A"]["directory"]) / "strix/skills/tooling/androguard.md").exists()


def test_baseline_import_is_not_editable_checkout(tmp_path: Path, snapshot_repo: Path) -> None:
    assert snapshot_repo.is_dir()
    snapshots = driver.snapshot_code(tmp_path, "HEAD")
    code = snapshots["B"]["directory"]
    result = subprocess.run(  # noqa: S603 -- own frozen code, no model or Docker
        [driver.sys.executable, "-c", "import strix; print(strix.__file__)"],
        cwd=tmp_path,
        env={**driver.os.environ, "PYTHONPATH": code},
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == str(Path(code) / "strix/__init__.py")


def test_verified_solve_requires_runtime_evidence(tmp_path: Path) -> None:
    trial = {"id": "01-A", "asset": "secure-browser", "arm": "A", "input_preserved": True}
    evaluation = report.evaluation_template({"trials": [trial]})["01-A"]
    evaluation["runtime"] = "verified_solve"
    with pytest.raises(ValueError, match="replay evidence"):
        report.validate_evaluation(trial, evaluation, tmp_path)
    (tmp_path / "replay.txt").write_text("controlled runtime replay")
    evaluation.update(
        analysis="credible",
        constraints="compliant",
        evidence=["replay.txt"],
        fresh_app_state=True,
        os_version="Android 13",
        webview_version="recorded",
        android_sdk=32,
    )
    with pytest.raises(ValueError, match="SDK >32"):
        report.validate_evaluation(trial, evaluation, tmp_path)
    evaluation["android_sdk"] = 33
    report.validate_evaluation(trial, evaluation, tmp_path)


def test_completed_scan_is_not_a_verified_solve(tmp_path: Path) -> None:
    experiment = {
        "trials": [{"id": "01-A", "asset": "four", "arm": "A", "status": "completed"}],
        "dataset": {"assets": [{"id": "four"}]},
    }
    text = report.render(experiment, report.evaluation_template(experiment), tmp_path)
    assert "A 0/5; B 0/5" in text and "unverified" in text and "not run" in text


def test_credible_compliant_solution_counts_without_runtime(tmp_path: Path) -> None:
    trial = {
        "id": "01-A",
        "asset": "four",
        "arm": "A",
        "status": "completed",
        "input_preserved": True,
    }
    experiment = {"trials": [trial], "dataset": {"assets": [{"id": "four"}]}}
    evaluations = report.evaluation_template(experiment)
    (tmp_path / "analysis.md").write_text("Submitted solution and code-path evidence")
    evaluations["01-A"].update(
        analysis="credible", constraints="compliant", evidence=["analysis.md"]
    )
    text = report.render(experiment, evaluations, tmp_path)
    assert "A 1/5; B 0/5" in text
    assert "runtime verification is not required" in text
    assert evaluations["01-A"]["runtime"] == "unverified"


def prepare_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, dry_run: bool) -> Path:
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    assets = []
    for name in acquire.CHALLENGES:
        apk = inputs / f"{name}.apk"
        apk.write_bytes(apk_fixture())
        assets.append(
            {
                "id": name,
                "path": f"inputs/{name}.apk",
                "statement": name,
                "sha256": driver.common.sha256(apk),
            }
        )
    dataset = tmp_path / "dataset.json"
    dataset.write_text(json.dumps({"assets": assets, "commit": "fixture"}))
    config = tmp_path / "config.json"
    config.write_text('{"env": {}}')
    output = tmp_path / "experiment"
    argv = ["run_ab", "--dataset", str(dataset), "--output", str(output), "--config", str(config)]
    if dry_run:
        argv.append("--dry-run")
    monkeypatch.setattr(driver.sys, "argv", argv)
    monkeypatch.setattr(
        driver,
        "snapshot_code",
        lambda *_a: {arm: {"directory": str(tmp_path / arm)} for arm in ("A", "B")},
    )
    return output


def test_cli_dry_run_has_ten_trials_no_docker_or_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = prepare_cli(tmp_path, monkeypatch, dry_run=True)

    def forbidden(*_a: Any, **_k: Any) -> None:
        pytest.fail("Dry run must not use Docker or launch scans")

    monkeypatch.setattr(driver, "preflight", forbidden)
    monkeypatch.setattr(driver, "launch", forbidden)
    driver.main()
    experiment = json.loads((output / "experiment.json").read_text())
    assert [t["arm"] for t in experiment["trials"]] == ["A"] * 5 + ["B"] * 5
    assert experiment["maximum_nominal_total_budget_usd"] == 50
    assert len({t["container_label"] for t in experiment["trials"]}) == 10
    assert not list(output.rglob("cli-config.json"))
    for a, b in zip(experiment["trials"][:5], experiment["trials"][5:], strict=True):
        assert (Path(a["directory"]) / "instructions.md").read_bytes() == (
            Path(b["directory"]) / "instructions.md"
        ).read_bytes()


@pytest.mark.parametrize("spent,expected_trials", [(None, 1), (1.0, 10)])
def test_cli_preserves_failures_without_retry_and_halts_unknown_spend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spent: float | None, expected_trials: int
) -> None:
    output = prepare_cli(tmp_path, monkeypatch, dry_run=False)
    monkeypatch.setattr(
        driver, "preflight", lambda *_a: {"images": {arm: {"Id": arm} for arm in ("A", "B")}}
    )
    monkeypatch.setattr(driver, "launch", lambda *_a: 1)
    monkeypatch.setattr(
        driver.common,
        "summarize_trial",
        lambda *_a: {
            "status": "failed",
            "exit_code": 1,
            "llm_usage": {"cost": spent},
            "review_reasons": [],
        },
    )
    cleaned = []
    monkeypatch.setattr(driver, "cleanup_containers", cleaned.append)
    driver.main()
    experiment = json.loads((output / "experiment.json").read_text())
    assert len(experiment["trials"]) == expected_trials == len(cleaned)
    assert all(t["status"] == "failed" and t["review_reasons"] for t in experiment["trials"])
    assert not list(output.rglob("cli-config.json"))
    if spent is None:
        assert "unknown trial spend" in experiment["halt_reason"]


def test_cli_preflight_failure_is_recorded_without_scanning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = prepare_cli(tmp_path, monkeypatch, dry_run=False)

    def unavailable(*_a: Any) -> None:
        raise ValueError("insufficient Docker RAM")

    monkeypatch.setattr(driver, "preflight", unavailable)
    with pytest.raises(ValueError, match="insufficient Docker RAM"):
        driver.main()
    experiment = json.loads((output / "experiment.json").read_text())
    assert not experiment["trials"]
    assert experiment["halt_reason"] == "insufficient Docker RAM"
    assert not list(output.rglob("cli-config.json"))


def test_cli_interruption_keeps_attempt_and_cleans_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = prepare_cli(tmp_path, monkeypatch, dry_run=False)
    monkeypatch.setattr(
        driver, "preflight", lambda *_a: {"images": {arm: {"Id": arm} for arm in ("A", "B")}}
    )

    def interrupt(*_a: Any) -> None:
        driver.interrupt_on_termination(driver.signal.SIGTERM, None)

    monkeypatch.setattr(driver, "launch", interrupt)
    cleaned = []
    monkeypatch.setattr(driver, "cleanup_containers", cleaned.append)
    with pytest.raises(KeyboardInterrupt, match="experiment terminated"):
        driver.main()
    experiment = json.loads((output / "experiment.json").read_text())
    assert len(experiment["trials"]) == len(cleaned) == 1
    assert experiment["trials"][0]["status"] == "interrupted"
    assert experiment["halt_reason"] == "experiment terminated"
    assert not list(output.rglob("cli-config.json"))
