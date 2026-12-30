"""Tests for Strix harness integrations with Android dynamic testing."""

from __future__ import annotations

import argparse
import json
import os
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.agents.prompt import render_system_prompt
from strix.android import mcp as android_mcp
from strix.android.configure import write_config
from strix.android.device import DeviceConfig
from strix.core.action_approvals import build_execution_facts
from strix.core.inputs import build_root_task
from strix.core.paths import runtime_state_dir
from strix.core.runner import _enrich_android_mcp_requests
from strix.interface import scan_setup, utils
from strix.interface.cli_args import load_resume_state
from strix.interface.viewer.server import list_android_artifacts, resolve_android_artifact
from strix.report.coverage import skill_coverage_gaps
from strix.tools.mcp import loader
from strix.tools.mcp.config import McpConnectionConfig
from strix.tools.mcp.registry import McpConnectionRequest
from strix.tools.test_objects.tools import with_mcp_registration_reminder
from strix.tools.threat_model.tools import _snap_to_scan_target


if TYPE_CHECKING:
    import pytest


def _make_apk(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"")
    return path


def test_runner_enriches_android_mcp_with_caido_upstream_and_run_state_dir(
    tmp_path: Path,
) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    cfg = DeviceConfig(
        avd="Pixel_API_35",
        state_dir=tmp_path / "default-state",
    )
    mcp_json = write_config(cfg, shared, tmp_path / "conn")
    android_cfg = McpConnectionConfig.model_validate(json.loads(mcp_json.read_text())[0])
    other_cfg = McpConnectionConfig(name="github", transport="http", url="https://mcp.example/v1")

    run_dir = tmp_path / "strix_runs" / "demo_run"
    enriched, android_names = _enrich_android_mcp_requests(
        [McpConnectionRequest(config=android_cfg), McpConnectionRequest(config=other_cfg)],
        run_dir=run_dir,
        caido_url="http://127.0.0.1:49152",
    )

    assert android_names == ["android"]
    assert enriched[0].config.env[android_mcp.ENV_STATE_DIR] == str((run_dir / "android").resolve())
    assert enriched[0].config.env[android_mcp.ENV_UPSTREAM_PROXY] == "127.0.0.1:49152"
    assert enriched[1].config == other_cfg


def test_android_mcp_env_overrides_apply_safely_and_reject_shared_dir_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    base = DeviceConfig(
        avd="Pixel_API_35",
        state_dir=tmp_path / "orig",
    )

    monkeypatch.setenv(android_mcp.ENV_STATE_DIR, str(tmp_path / "run-android"))
    monkeypatch.setenv(android_mcp.ENV_UPSTREAM_PROXY, "127.0.0.1:48080")
    updated = android_mcp._apply_runner_env_overrides(base, shared)
    assert updated.state_dir == (tmp_path / "run-android").resolve()
    assert updated.upstream_proxy == "127.0.0.1:48080"

    # Never place evidence state inside the writable shared target directory.
    monkeypatch.setenv(android_mcp.ENV_STATE_DIR, str(shared / "inside"))
    safe = android_mcp._apply_runner_env_overrides(base, shared)
    assert safe.state_dir == base.state_dir

    # Explicit operator upstream_proxy in device.json takes precedence over runner env.
    explicit = base.model_copy(update={"upstream_proxy": "127.0.0.1:9999"})
    kept = android_mcp._apply_runner_env_overrides(explicit, shared)
    assert kept.upstream_proxy == "127.0.0.1:9999"


def test_viewer_android_artifacts_list_and_resolve_safely(tmp_path: Path) -> None:
    run_dir = tmp_path / "strix_runs" / "mobile_1"
    dev_dir = run_dir / "android" / "runs" / "strixabc123"
    (dev_dir / "proxy").mkdir(parents=True)
    (dev_dir / "device.json").write_text(json.dumps({"run_id": "strixabc123", "sdk": "35"}))
    (dev_dir / "screenshot-1.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (dev_dir / "proxy-traffic.jsonl").write_text('{"id":"1","status_code":200}\n')
    (dev_dir / "http-requests.jsonl").write_text('{"method":"GET","path":"/"}\n')
    (dev_dir / "install-1.apk").write_bytes(b"apk")
    (dev_dir / "proxy" / "ca.pem").write_text("CERT")
    (dev_dir / "proxy" / "leaf-key.pem").write_text("SECRET KEY")

    listing = list_android_artifacts(run_dir)
    assert len(listing["device_runs"]) == 1
    device_run = listing["device_runs"][0]
    assert device_run["run_id"] == "strixabc123"
    assert device_run["device"]["sdk"] == "35"
    names = {item["name"] for item in device_run["files"]}
    expected = {
        "device.json",
        "screenshot-1.png",
        "proxy-traffic.jsonl",
        "http-requests.jsonl",
        "ca.pem",
    }
    assert expected <= names
    assert "leaf-key.pem" not in names
    assert "install-1.apk" not in names

    assert (
        resolve_android_artifact(run_dir, "strixabc123/screenshot-1.png")
        == (dev_dir / "screenshot-1.png").resolve()
    )
    assert resolve_android_artifact(run_dir, "strixabc123/proxy/leaf-key.pem") is None
    assert resolve_android_artifact(run_dir, "strixabc123/install-1.apk") is None
    assert resolve_android_artifact(run_dir, "../run.json") is None


def test_android_viewer_rejects_redirected_artifact_root(tmp_path: Path) -> None:
    run = tmp_path / "run"
    run.mkdir()
    outside = tmp_path / "private" / "runs" / "device"
    outside.mkdir(parents=True)
    (outside / "file.txt").write_text("private")
    (run / "android").symlink_to(tmp_path / "private", target_is_directory=True)
    assert list_android_artifacts(run) == {"device_runs": []}
    assert resolve_android_artifact(run, "device/file.txt") is None


def test_android_current_directory_keeps_private_state_and_default_servers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "project"
    target.mkdir()
    monkeypatch.chdir(target)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("STRIX_MCP_CONFIG", raising=False)
    defaults = tmp_path / "mcp-servers.json"
    defaults.write_text(
        json.dumps([{"name": "docs", "transport": "http", "url": "https://docs.example/mcp"}])
    )
    monkeypatch.setattr(loader, "_DEFAULT_PATH", defaults)
    args = argparse.Namespace(
        android_device=True,
        android_serial="emulator-5554",
        run_name="test",
        targets_info=[{"type": "local_code", "details": {"target_path": "."}}],
    )
    scan_setup._configure_android_device(args)
    assert not Path(args.android_mcp_config).is_relative_to(target)
    docs, android = loader.load_user_mcp_configs()
    assert (docs.name, android.name) == ("docs", "android")
    device_path = Path(android.args[android.args.index("--config") + 1])
    config = DeviceConfig.model_validate_json(device_path.read_text())
    assert not config.state_dir.is_relative_to(target)
    assert android.env[android_mcp.ENV_STATE_DIR] == str(config.state_dir)
    assert android.args[-1] == str(target.resolve())
    evidence = config.state_dir / "runs" / "device" / "log.txt"
    evidence.parent.mkdir(parents=True)
    evidence.write_text("test")
    run = target / "strix_runs" / args.run_name
    assert list_android_artifacts(run)["device_runs"][0]["run_id"] == "device"
    assert resolve_android_artifact(run, "device/log.txt") == evidence


def test_prepare_run_and_resume_with_android_device_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setattr(utils, "_docker_staging_root", lambda: tmp_path / "tmp")
    monkeypatch.delenv("STRIX_MCP_CONFIG", raising=False)

    # Pre-existing user MCP server should be merged alongside the generated android server.
    extra_mcp = tmp_path / "extra-mcp.json"
    extra_mcp.write_text(
        json.dumps([{"name": "docs", "transport": "http", "url": "https://docs.example/mcp"}])
    )
    monkeypatch.setenv("STRIX_MCP_CONFIG", str(extra_mcp))

    apk = _make_apk(tmp_path / "payments.apk")
    args = argparse.Namespace(
        target=[str(apk), str(project)],
        target_list=None,
        targets_info=[],
        local_sources=[],
        resume=None,
        scan_mode="quick",
        scope_mode="full",
        diff_base=None,
        non_interactive=True,
        instruction=None,
        user_instruction=None,
        workspace_files=[],
        workspace_mount=None,
        skills=[],
        mcp_config=None,
        android_device=True,
        android_avd="Pixel_API_35",
        android_serial=None,
        android_window=False,
        android_snapshot=None,
    )
    scan_setup.build_targets_info(args)
    scan_setup.prepare_run(args)

    mcp_path = Path(os.environ["STRIX_MCP_CONFIG"])
    assert mcp_path.is_file()
    assert not mcp_path.is_relative_to(project)
    connections = json.loads(mcp_path.read_text())
    assert [c["name"] for c in connections] == ["docs", "android"]

    root_task = build_root_task({"targets": args.targets_info})
    assert "android_dynamic" in root_task
    assert "android_install" in root_task

    # Simulate resuming the same run after clearing STRIX_MCP_CONFIG.
    run_dir = project / "strix_runs" / args.run_name
    state_dir = runtime_state_dir(run_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "agents.json").write_text("{}")
    monkeypatch.delenv("STRIX_MCP_CONFIG", raising=False)

    resume_args = argparse.Namespace(
        resume=args.run_name,
        instruction=None,
        skills=[],
        user_instruction=None,
        workspace_files=[],
        mcp_config=None,
        scan_mode="deep",
    )
    load_resume_state(resume_args)
    assert os.environ["STRIX_MCP_CONFIG"] == str(mcp_path)
    assert any(
        src.get("workspace_subdir") == utils.ANDROID_APK_WORKSPACE_SUBDIR
        for src in resume_args.local_sources
    )

    record = run_dir / "run.json"
    state = json.loads(record.read_text())
    state["android_mcp_config"] = str(extra_mcp)
    record.write_text(json.dumps(state))
    monkeypatch.delenv("STRIX_MCP_CONFIG")
    load_resume_state(resume_args)
    assert "STRIX_MCP_CONFIG" not in os.environ


def test_action_approvals_and_system_prompt_reflect_android_device_mcp() -> None:
    facts = build_execution_facts(
        {"authorized_targets": [], "android_device_mcp": "android"},
        [],
    )
    assert facts["disposable_android_device_mcp"] == "android"
    assert "disposable_android_device_mcp" not in build_execution_facts(
        {"authorized_targets": []}, []
    )

    with_device = render_system_prompt(
        is_root=True,
        system_prompt_context={"android_device_mcp": "android", "authorized_targets": []},
    )
    without_device = render_system_prompt(
        is_root=True,
        system_prompt_context={"authorized_targets": []},
    )
    assert "ANDROID DEVICE COORDINATION" in with_device
    assert "android_dynamic" in with_device
    assert "ANDROID DEVICE COORDINATION" not in without_device


def test_coverage_gaps_track_android_static_and_dynamic_skills() -> None:
    agents = [
        {"agent_name": "Mobile Static", "skills": ["technologies/android_static"]},
        {"agent_name": "Mobile Dynamic", "skills": ["android_dynamic"]},
    ]
    gaps = skill_coverage_gaps([], agents)
    assert {gap["risk_area"] for gap in gaps} == {"android static", "android dynamic"}

    recorded = [
        {
            "surface": "MainActivity WebView bridge",
            "risk_area": "Android WebView JavaScript interface exposure",
            "outcome": "no_issue_found",
        }
    ]
    assert skill_coverage_gaps(recorded, agents) == []


def test_threat_model_snaps_apk_names_and_package_ids_to_mobile_target(tmp_path: Path) -> None:
    apk_scan = ["/workspace/android-apks/payments.apk"]
    assert _snap_to_scan_target("payments.apk", apk_scan) == apk_scan[0]
    assert _snap_to_scan_target("payments", apk_scan) == apk_scan[0]
    assert _snap_to_scan_target("com.acme.payments", apk_scan) == apk_scan[0]

    # Package ID snaps to a single local directory when no remote target exists.
    local_dir = tmp_path / "mobile-dir"
    local_dir.mkdir()
    assert _snap_to_scan_target("com.acme.payments", [str(local_dir)]) == str(local_dir)

    # Never mis-snap a remote domain when a remote web target is present alongside local code.
    combined = [str(local_dir), "https://api.example.com"]
    assert _snap_to_scan_target("auth.other.example", combined) == "auth.other.example"
    assert _snap_to_scan_target("https://api.example.com/v1", combined) == "https://api.example.com"


def test_mcp_registration_reminder_triggers_only_on_http_201() -> None:
    created_block = {"type": "text", "text": json.dumps({"id": "7", "status_code": 201})}
    reminded = with_mcp_registration_reminder(created_block)
    assert isinstance(reminded, dict)
    assert "register_test_object" in reminded["text"]

    # Multi-block output gets a trailing text block.
    blocks = [{"type": "text", "text": "HTTP/1.1 201 Created\r\nLocation: /users/42"}]
    reminded_blocks = with_mcp_registration_reminder(blocks)
    assert len(reminded_blocks) == 2
    assert "register_test_object" in reminded_blocks[1]["text"]

    # Errored MCP output or non-HTTP numbers like issue #201 must not trigger.
    err: dict[str, Any] = {"success": False, "type": "text", "text": '{"status_code": 201}'}
    assert with_mcp_registration_reminder(err) == err
    non_http = {"type": "text", "text": "Fetched GitHub issue #201 successfully"}
    assert with_mcp_registration_reminder(non_http) == non_http
