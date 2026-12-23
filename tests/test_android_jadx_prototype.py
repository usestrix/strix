"""Prototype guidance and A/B-driver tests (no Docker, LLM, or APK parsing)."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from strix import skills


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "android_jadx_ab", ROOT / "benchmarks" / "android-jadx" / "run_ab.py"
)
assert SPEC is not None and SPEC.loader is not None
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)


@pytest.fixture(autouse=True)
def isolate_skills(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(skills.SKILLS_DIR_ENV, "")
    monkeypatch.setattr(skills, "_EXTRA_SKILL_DIRS", [])


def test_android_skills_discover_and_load() -> None:
    assert skills.validate_requested_skills(["android_static", "tooling/jadx"]) is None
    loaded = skills.load_skills(["android_static", "jadx"])
    assert "# Android APK Static Security Review" in loaded["android_static"]
    assert "# JADX CLI Playbook" in loaded["jadx"]
    assert not loaded["jadx"].startswith("---")


def test_alternating_balanced_order() -> None:
    assert driver.trial_order(3) == ["A", "B", "B", "A", "A", "B"]
    assert driver.trial_order(1) == ["A", "B"]


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf"])
def test_invalid_budgets(value: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        driver.positive_budget(value)


def test_trial_preserves_original_and_shadows_baseline_guide(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    apk = tmp_path / "input.apk"
    apk.write_bytes(b"test APK fixture")
    config = tmp_path / "config.json"
    config.write_text('{"env": {"LLM_API_KEY": "test-only"}}')
    baseline = tmp_path / "trial-A"
    treatment = tmp_path / "trial-B"
    target = driver.prepare_trial(baseline, apk, "A", config)
    driver.prepare_trial(treatment, apk, "B", config)
    assert list(target.iterdir()) == [target / "allsafe.apk"]
    assert driver.sha256(target / "allsafe.apk") == driver.sha256(apk)
    (target / "allsafe.apk").write_bytes(b"changed sandbox copy")
    assert apk.read_bytes() == b"test APK fixture"
    assert config.read_text() == '{"env": {"LLM_API_KEY": "test-only"}}'
    assert (baseline / "cli-config.json").stat().st_mode & 0o777 == 0o600
    assert json.loads((baseline / "mcp.json").read_text()) == {"mcpServers": {}}
    monkeypatch.setenv(skills.SKILLS_DIR_ENV, str(baseline / "skills"))
    assert "--output-dir" not in skills.load_skills(["jadx"])["jadx"]
    assert "unavailable" in skills.load_skills(["jadx"])["jadx"]
    monkeypatch.setenv(skills.SKILLS_DIR_ENV, str(treatment / "skills"))
    assert "--output-dir" in skills.load_skills(["jadx"])["jadx"]
    with pytest.raises(FileExistsError):
        driver.prepare_trial(baseline, apk, "A", config)


def test_commands_share_controls_but_only_treatment_preloads_jadx(tmp_path: Path) -> None:
    baseline = driver.build_command(tmp_path, "A", 3, 80)
    treatment = driver.build_command(tmp_path, "B", 3, 80)
    index = baseline.index("--skills") + 1
    assert baseline[index] == "android_static"
    assert treatment[index] == "android_static,jadx"
    treatment[index] = baseline[index]
    assert baseline == treatment
    assert "--scope-mode" in baseline and "full" in baseline
    assert "--mcp-config" in baseline and "-n" in baseline


def test_freeze_config_records_only_non_secret_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "config.json"
    source.write_text('{"env": {"LLM_API_KEY": "test-only"}}')
    destination = tmp_path / "frozen.json"
    overrides: list[Path] = []
    monkeypatch.setattr(driver, "apply_config_override", overrides.append)
    monkeypatch.setattr(
        driver,
        "load_settings",
        lambda: SimpleNamespace(
            llm=SimpleNamespace(
                model="test/model",
                reasoning_effort="high",
                effort_models=[],
                api_type=None,
                api_key="test-only",
            )
        ),
    )
    controls = driver.freeze_config(source, destination)
    assert destination.read_bytes() == source.read_bytes()
    assert destination.stat().st_mode & 0o777 == 0o600
    assert overrides == [destination]
    assert controls["model"] == "test/model"
    assert "test-only" not in json.dumps(controls)


def test_image_validation_rejects_unrelated_layers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(driver, "inspect_image", lambda image: {"RootFS": {"Layers": [image]}})
    with pytest.raises(ValueError, match="exact baseline"):
        driver.verify_images({"A": "old", "B": "fresh"})


def test_image_validation_pins_ids_and_probes_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    info = {
        "baseline": {"Id": "sha256:a", "RootFS": {"Layers": ["base"]}},
        "jadx": {"Id": "sha256:b", "RootFS": {"Layers": ["base", "java-jadx"]}},
    }
    calls: list[list[str]] = []
    monkeypatch.setattr(driver, "inspect_image", lambda image: info[image])

    def run(command: list[str], **_kwargs: Any) -> None:
        calls.append(command)

    monkeypatch.setattr(driver.subprocess, "run", run)
    result = driver.verify_images({"A": "baseline", "B": "jadx"})
    assert result["A"]["Id"] == "sha256:a"
    assert "! command -v jadx" in calls[0]
    assert 'test "$(jadx --version)" = 1.5.7' in calls[1]
    assert all("none" in command for command in calls)


def test_missing_record_is_not_clean(tmp_path: Path) -> None:
    summary = driver.summarize_trial(tmp_path, 0, 1.23, 3)
    assert summary["status"] is None
    assert summary["review_reasons"]
    assert summary["validation"] == "not manually evaluated"


def test_budget_wrap_up_requires_review(tmp_path: Path) -> None:
    run = tmp_path / "strix_runs" / "run"
    run.mkdir(parents=True)
    (run / "run.json").write_text(json.dumps({"status": "completed", "llm_usage": {"cost": 2.9}}))
    (run / "vulnerabilities.json").write_text('[{"title": "candidate"}]')
    summary = driver.summarize_trial(tmp_path, 2, 10, 3)
    assert summary["reported_findings"] == 1
    assert "near-budget" in summary["review_reasons"][0]
    assert "manual review" in summary["coverage"]
