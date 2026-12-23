from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from strix.android import worker
from strix.android.apk import sdk_tool, signer_digests
from strix.android.assess import run_assessment
from strix.android.targets import android_targets
from strix.interface.cli_args import parse_arguments
from strix.interface.main import main


MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="dev.strix.fixture">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="33"/>
    <application android:debuggable="DEBUG" android:hasCode="false"
        android:networkSecurityConfig="@xml/network_policy">
        <activity android:name="android.app.Activity" android:exported="true">
            <intent-filter><action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/></intent-filter>
        </activity>
    </application>
</manifest>"""


def source_tree(tmp_path: Path) -> Path:
    root = tmp_path / "checkout"
    for variant, value in (("debug", "true"), ("release", "false")):
        source = root / "app" / "src" / variant
        source.mkdir(parents=True)
        (source / "AndroidManifest.xml").write_text(MANIFEST.replace("DEBUG", value))
    return root


@pytest.mark.parametrize(
    "args, message",
    [
        (["-t", "missing.apk"], "APK file not found"),
        (["-t", ".", "--android-analysis", "both"], "require a built APK"),
        (["-t", ".", "-t", ".", "--android-analysis", "static"], "at most one"),
    ],
)
def test_android_target_errors(
    args: list[str],
    message: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "argv", ["strix", *args])
    with pytest.raises(SystemExit):
        parse_arguments()
    assert message in capsys.readouterr().err


def test_source_cli_offline_reports_locations_and_excludes_comments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = source_tree(tmp_path)
    (source / "App.kt").write_text(
        "// WebView.setWebContentsDebuggingEnabled(true)\n"
        'val note = "WebView.setWebContentsDebuggingEnabled(true)"\n'
        "fun debug() = WebView.setWebContentsDebuggingEnabled(true)\n"
    )
    (source / "build.gradle.kts").write_text(
        "android { buildTypes { debug { isDebuggable = true } } }"
    )
    other = tmp_path / "External.kt"
    other.write_text("WebView.setWebContentsDebuggingEnabled(true)")
    (source / "linked.kt").symlink_to(other)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(
        sys, "argv", ["strix", "-n", "-t", str(source), "--android-analysis", "static"]
    )
    with pytest.raises(SystemExit) as exit_info:
        main()
    assert exit_info.value.code == 2
    (folder,) = (tmp_path / "strix_runs").iterdir()
    data = json.loads((folder / "android/assessment.json").read_text())
    assert data["device"]["status"] == "not_requested"
    assert data["status"] == "completed"
    obs = data["stages"]["source"]["observations"]
    assert any(o["rule"].startswith("Gradle") and o["line"] == 1 for o in obs)
    assert {o["value"] for o in obs if o["rule"] == "debuggable"} == {"true", "false"}
    (finding,) = json.loads((folder / "vulnerabilities.json").read_text())
    assert finding["code_locations"] == [{"file": "App.kt", "start_line": 3}]
    assert (folder / "findings.sarif").exists()


def test_bad_apk_retains_source_results(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = source_tree(tmp_path)
    apk = tmp_path / "test.apk"
    apk.write_bytes(b"not a zip")
    monkeypatch.chdir(tmp_path)
    folder, status, _ = run_assessment(android_targets([str(source), str(apk)], "both"), "both")
    evidence = json.loads((folder / "android/assessment.json").read_text())
    assert status == "incomplete"
    assert evidence["stages"]["source"]["observations"]
    assert evidence["stages"]["apk"]["errors"]
    assert set(evidence["device"]["checks"].values()) == {"not_run"}


@pytest.mark.parametrize(
    "label",
    ["Signer #1", "Signer (minSdkVersion=33, maxSdkVersion=2147483647)", "V3.0 Signer:"],
)
def test_signer_digests_across_apksigner_output_formats(label: str) -> None:
    digest = "ab" * 32
    output = (
        "Verifies\n"
        f"{label} certificate DN: CN=Test\n"
        f"{label} certificate SHA-256 digest: {digest}\n"
        f"{label} public key SHA-256 digest: {'cd' * 32}\n"
        f"Source Stamp Signer certificate SHA-256 digest: {'ef' * 32}\n"
    )
    assert signer_digests(output) == [digest]


@pytest.fixture(scope="module")
def signed_variants(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Build genuine binary XML, compiled resources and APK signatures if the SDK is installed."""
    sdk = os.environ.get("ANDROID_HOME")
    jars = sorted((Path(sdk) / "platforms").glob("*/android.jar")) if sdk else []
    if not jars:
        pytest.skip("needs ANDROID_HOME with an Android SDK platform and build-tools")
    root = tmp_path_factory.mktemp("android-sdk-fixture")
    java = os.environ.get("JAVA_HOME")
    keytool = str(Path(java) / "bin/keytool") if java else "keytool"
    resources = root / "res/xml"
    resources.mkdir(parents=True)
    (resources / "network_policy.xml").write_text(
        '<network-security-config><base-config cleartextTrafficPermitted="false"/>'
        "</network-security-config>"
    )
    aapt = sdk_tool("aapt2")

    def run(*args: str) -> None:
        subprocess.run(args, cwd=root, capture_output=True, check=True, timeout=60)  # noqa: S603

    run(
        keytool,
        "-genkeypair",
        "-keystore",
        "fixture.p12",
        "-alias",
        "fixture",
        "-keyalg",
        "RSA",
        "-dname",
        "CN=Test",
        "-storepass",
        "testing",
        "-keypass",
        "testing",
    )
    run(aapt, "compile", "--dir", "res", "-o", "res.zip")
    variants: dict[str, Path] = {}
    for variant in ("release", "debug"):
        (root / "AndroidManifest.xml").write_text(
            MANIFEST.replace("DEBUG", str(variant == "debug").lower())
        )
        run(
            aapt,
            "link",
            "-I",
            str(jars[-1]),
            "--manifest",
            "AndroidManifest.xml",
            "res.zip",
            "-o",
            "unsigned.apk",
        )
        variants[variant] = root / f"{variant}.apk"
        run(
            sdk_tool("apksigner"),
            "sign",
            "--ks",
            "fixture.p12",
            "--ks-pass",
            "pass:testing",
            "--out",
            str(variants[variant]),
            "unsigned.apk",
        )
    return variants


@pytest.mark.parametrize("variant", ["debug", "release"])
def test_packaged_variant_and_separate_source_evidence(
    signed_variants: dict[str, Path], variant: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    apk = signed_variants[variant]
    source = source_tree(tmp_path)
    monkeypatch.chdir(tmp_path)
    mode = "static" if variant == "release" else "both"
    monkeypatch.setattr(shutil, "which", lambda _: None)  # SDK via ANDROID_HOME; worker offline
    monkeypatch.delenv("STRIX_ANDROID_WORKER", raising=False)
    folder, status, findings = run_assessment(android_targets([str(apk), str(source)], mode), mode)
    data = json.loads((folder / "android/assessment.json").read_text())
    stage = data["stages"]["apk"]
    assert not stage["errors"]
    assert stage["metadata"]["signature_verified"] and stage["metadata"]["signer_sha256"]
    assert stage["metadata"]["sha256"] == hashlib.sha256(apk.read_bytes()).hexdigest()
    assert any(o["rule"] == "base-config.cleartextTrafficPermitted" for o in stage["observations"])
    assert len(data["comparisons"]) >= 2
    if variant == "release":
        assert status == "completed" and not findings
    else:
        assert status == "incomplete" and data["device"]["status"] == "not_run"
        assert [f["title"] for f in findings] == ["APK: debuggable = true"]


@pytest.mark.parametrize("outcome", ["success", "interrupt", "start_error", "cleanup_error"])
def test_redroid_lifecycle(outcome: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    image = "redroid/redroid@sha256:" + "ab" * 32
    monkeypatch.setenv("STRIX_ANDROID_IMAGE", image)
    commands: list[list[str]] = []
    serial = "127.0.0.1:45678"

    def command(args: list[str], _env: dict[str, str], _timeout: int = 30) -> str:
        commands.append(args)
        if args[1] == "inspect":
            return "sha256:" + "cd" * 32
        if args[1] == "port":
            return serial
        if args[1] == "connect":
            return f"connected to {serial}"
        if (outcome == "start_error" and args[1] == "start") or (
            outcome == "cleanup_error" and args[1] == "rm"
        ):
            raise ValueError(outcome)
        return ""

    def checks(
        adb: list[str], _env: dict[str, str], apk: Path, package: str, result: dict[str, Any]
    ) -> None:
        assert adb == ["/usr/bin/adb", "-s", serial]
        assert apk == tmp_path / "app.apk"
        assert package == "dev.strix.fixture"
        if outcome == "interrupt":
            raise KeyboardInterrupt
        result["checks"] = {
            "boot": "passed",
            "install": "passed",
            "launch": "passed",
            "permissions": "observed",
            "crash_sample": "observed",
        }

    monkeypatch.setattr(worker, "command", command)
    monkeypatch.setattr(worker, "device_checks", checks)
    if outcome == "interrupt":
        with pytest.raises(KeyboardInterrupt):
            worker.run_device(tmp_path / "app.apk", "dev.strix.fixture")
    else:
        result = worker.run_device(tmp_path / "app.apk", "dev.strix.fixture")
        assert result["profile"] == "redroid-smoke-v1"
        assert result["image"] == image
        assert result["image_id"] == "sha256:" + "cd" * 32
        assert result["status"] == ("completed" if outcome == "success" else "incomplete")
        assert result["cleanup"] == ("unconfirmed" if outcome == "cleanup_error" else "removed")
        assert bool(result["errors"]) == (outcome != "success")
    group = commands[0][3]
    assert commands[0] == [
        "/usr/bin/docker",
        "create",
        "--name",
        group,
        "--privileged",
        "--pull=never",
        "--publish",
        "127.0.0.1::5555",
        "--volume",
        "/data",
        "--",
        image,
        "androidboot.use_memfd=1",
        "androidboot.redroid_gpu_mode=guest",
    ]
    assert commands[-1] == ["/usr/bin/docker", "rm", "--force", "--volumes", group]
    if outcome != "start_error":
        assert commands[-2] == ["/usr/bin/adb", "disconnect", serial]


@pytest.mark.parametrize("raw", ["0.0.0.0:5555", "127.0.0.1:0", "127.0.0.1:65536", ""])
def test_redroid_rejects_invalid_adb_binding(raw: str) -> None:
    with pytest.raises(ValueError, match="loopback-only"):
        worker.instance_serial(raw)


def test_redroid_waits_for_adb(monkeypatch: pytest.MonkeyPatch) -> None:
    responses: list[str | ValueError] = [
        ValueError("connection refused"),
        "not ready",
        "connected to 127.0.0.1:5555",
    ]
    replies = iter(responses)

    def command(args: list[str], _env: dict[str, str], _timeout: int) -> str:
        assert args == ["adb", "connect", "127.0.0.1:5555"]
        reply = next(replies)
        if isinstance(reply, ValueError):
            raise reply
        return reply

    monkeypatch.setattr(worker, "command", command)
    monkeypatch.setattr(time, "sleep", lambda _: None)
    worker.connect_device("adb", "127.0.0.1:5555", {})


def test_redroid_reports_exited_container(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(time, "sleep", lambda _: None)
    monkeypatch.setattr(worker, "command", lambda *_args: "connection refused")
    with pytest.raises(ValueError, match="binder"):
        worker.connect_device("adb", "127.0.0.1:5555", {}, lambda: False)


def test_redroid_connect_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = iter([0, 0, 91])
    monkeypatch.setattr(time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(time, "sleep", lambda _: None)
    monkeypatch.setattr(worker, "command", lambda *_args: "connection refused")
    with pytest.raises(ValueError, match="Timed out connecting to redroid"):
        worker.connect_device("adb", "127.0.0.1:5555", {})


def test_redroid_missing_dependencies(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(shutil, "which", lambda _: None)
    result = worker.run_device(tmp_path / "app.apk", "dev.strix.fixture")
    assert result["status"] == "not_run"
    assert "redroid worker" in result["errors"][0]
    assert set(result["checks"].values()) == {"not_run"}


@pytest.mark.parametrize("incompatible", [False, True])
def test_device_profile_observes_only_installed_package(
    incompatible: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = "dev.strix.fixture"
    adb = ["adb", "-s", "192.0.2.1:6520"]
    apk = tmp_path / "app.apk"
    replies = {
        ("wait-for-device",): "",
        ("shell", "getprop", "sys.boot_completed"): "1",
        ("shell", "pm", "path", "android"): "package:/system/framework/framework-res.apk",
        ("shell", "getprop", "ro.build.fingerprint"): "fixture-build",
        ("shell", "getprop", "ro.product.cpu.abilist"): "x86_64",
        ("shell", "getprop", "ro.build.version.sdk"): "36",
        ("shell", "pm", "list", "packages", package): "",
        ("install", str(apk)): "Failure [INSTALL_FAILED_NO_MATCHING_ABIS]"
        if incompatible
        else "Success",
        (
            "shell",
            "am",
            "start",
            "-W",
            "-a",
            "android.intent.action.MAIN",
            "-c",
            "android.intent.category.LAUNCHER",
            "-p",
            package,
        ): f"Status: ok\nActivity: {package}/.Main",
        (
            "shell",
            "dumpsys",
            "package",
            package,
        ): f"Package [{package}]\n  a.READ: granted=true\n  b.WRITE: granted=false",
        (
            "logcat",
            "-b",
            "crash",
            "-d",
            "-s",
            "AndroidRuntime:E",
        ): "Process: dev.other.app, PID: 123",
    }

    def command(args: list[str], _env: dict[str, str], _timeout: int) -> str:
        assert args[:3] == adb
        return replies[tuple(args[3:])]

    monkeypatch.setattr(worker, "command", command)
    monkeypatch.setattr(time, "sleep", lambda _: None)
    result = worker.initial_result()
    if incompatible:
        with pytest.raises(ValueError, match="NO_MATCHING_ABIS"):
            worker.device_checks(adb, {}, apk, package, result)
        assert result["checks"]["install"] == "failed"
        assert result["checks"]["launch"] == "not_run"
    else:
        worker.device_checks(adb, {}, apk, package, result)
        assert result["checks"]["launch"] == "passed"
        assert result["granted_permissions"] == ["a.READ"]
        assert not result["java_crash_observed"]


@pytest.mark.skipif(
    os.environ.get("STRIX_TEST_ANDROID_DEVICE") != "1", reason="opt-in live redroid worker"
)
def test_live_worker_clean_installs_twice(
    signed_variants: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    groups = set()
    for _ in range(2):
        targets = android_targets([str(signed_variants["release"])], "both")
        folder, status, _ = run_assessment(targets, "both")
        evidence = json.loads((folder / "android/assessment.json").read_text())
        assert status == "completed", evidence
        assert evidence["device"]["profile"] == "redroid-smoke-v1"
        assert evidence["device"]["image_id"].startswith("sha256:")
        assert evidence["device"]["cleanup"] == "removed"
        groups.add(evidence["device"]["group"])
    assert len(groups) == 2
