"""No-network/no-model checks for the Ghera factorial runner."""

import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


def load_script(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "benchmarks/ghera-pilot" / f"{name}.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_order_is_full_factorial_and_deterministic():
    runner = load_script("run_matrix")
    assets = ["asset-01", "asset-02", "asset-03", "asset-04"]
    order = runner.trial_order(assets)
    assert len(order) == 32
    assert Counter(order) == Counter((asset, arm) for asset in assets for arm in runner.ARMS)
    assert runner.trial_order(assets) == order
    assert runner.trial_order(assets, seed=17) != order


def test_empty_and_combined_tool_sets():
    builder = load_script("build_images")
    assert builder.enabled("empty") == []
    assert builder.enabled("JPA") == ["J", "P", "A"]
    assert len(builder.ARMS) == 8


def test_pinned_dataset_and_neutral_pair_assignment():
    acquire = load_script("acquire")
    assert len(acquire.COMMIT) == 40
    assert len(acquire.CASES) == 2
    assert "raw/" in acquire.BASE


def test_continuation_retries_interruptions_without_repeating_successes():
    runner = load_script("run_matrix")
    full = [("asset-01", "J"), ("asset-01", "A"), ("asset-02", "P")]
    prior = [
        {"asset": "asset-01", "arm": "J", "status": "completed", "wall_timeout": False},
        {"asset": "asset-01", "arm": "A", "status": "interrupted", "wall_timeout": True},
    ]
    assert runner.continuation_order(full, prior) == [("asset-01", "A"), ("asset-02", "P")]
    assert runner.WALL_LIMIT is None


def test_launch_has_no_wall_timeout(tmp_path, monkeypatch):
    runner = load_script("run_matrix")

    class Process:
        def wait(self, *, timeout):
            assert timeout is None
            return 0

    monkeypatch.setattr(runner.subprocess, "Popen", lambda *_args, **_kwargs: Process())
    assert runner.launch(["test-only"], tmp_path, {}, runner.WALL_LIMIT) == (0, False)


def test_reconcile_naturally_finished_cli_preserves_old_attempts(tmp_path):
    runner = load_script("run_matrix")
    directory = tmp_path / "inflight"
    record = directory / "strix_runs/test-run"
    record.mkdir(parents=True)
    (record / "run.json").write_text(
        json.dumps(
            {
                "status": "completed",
                "start_time": "2026-12-12T23:00:00+00:00",
                "end_time": "2026-12-12T23:06:00+00:00",
                "llm_usage": {"cost": 0.75},
            }
        )
    )
    (record / "vulnerabilities.json").write_text('[{"id": "test-finding"}]')
    interrupted = {"asset": "asset-01", "arm": "J", "status": "interrupted", "wall_timeout": True}
    path = tmp_path / "original.json"
    path.write_text(
        json.dumps(
            {
                "trials": [
                    interrupted,
                    {
                        "asset": "asset-02",
                        "arm": "P",
                        "status": "prepared",
                        "directory": str(directory),
                    },
                ]
            }
        )
    )
    attempts = runner.reconcile_prior(path)
    assert attempts[0] == interrupted
    assert attempts[1]["status"] == "completed"
    assert attempts[1]["wall_seconds"] == 360
    assert attempts[1]["exit_code"] == 2
    assert attempts[1]["exit_code_inferred_from_completed_record"] is True
    assert attempts[1]["wall_timeout"] is False


def test_dry_run_has_no_processes_and_identical_guidance(tmp_path, monkeypatch):
    runner = load_script("run_matrix")
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    for index in range(4):
        (inputs / f"asset-{index:02d}.apk").write_bytes(b"test-only-apk")
    images = tmp_path / "images.json"
    images.write_text(json.dumps({arm: {"Id": "test-image"} for arm in runner.ARMS}))
    source_config = tmp_path / "source-config.json"
    source_config.write_text('{"env": {}}')
    output = tmp_path / "comparison"

    def freeze(source, destination):
        destination.write_text(source.read_text())
        return {"model": "test-model"}

    def forbidden(*_args, **_kwargs):
        pytest.fail("dry run must not spawn a process or touch Docker")

    monkeypatch.setattr(runner, "freeze_config", freeze)
    monkeypatch.setattr(runner, "launch", forbidden)
    monkeypatch.setattr(runner, "cleanup_containers", forbidden)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_matrix",
            "--inputs",
            str(inputs),
            "--images",
            str(images),
            "--output",
            str(output),
            "--config",
            str(source_config),
            "--network",
            "test-network",
            "--deadline-epoch",
            "0",
            "--dry-run",
        ],
    )
    runner.main()
    record = json.loads((output / "experiment.json").read_text())
    assert len(record["trials"]) == 32
    assert record["maximum_nominal_total_budget_usd"] == 96
    assert not list(output.rglob("cli-config.json"))
    guides = {
        (directory / "skills/custom/ghera_tools.md").read_text()
        for directory in output.glob("trial-*")
    }
    assert len(guides) == 1
    for trial in record["trials"]:
        command = trial["command"]
        assert command[command.index("--max-budget") + 1] == "3.0"
        assert command[command.index("--skills") + 1] == "android_static,ghera_tools"
        assert "--resume" not in command
        assert (Path(trial["directory"]) / "target/input.apk").exists()
