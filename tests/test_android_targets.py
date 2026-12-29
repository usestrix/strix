"""A direct APK target is a standard agent scan of a staged copy of the file."""

from __future__ import annotations

import zipfile
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.inputs import build_root_task, build_scan_targets
from strix.interface import utils
from strix.interface.utils import generate_run_name, infer_target_type, stage_android_apks


if TYPE_CHECKING:
    from pathlib import Path


def make_apk(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"")
    return path


def apk_target(path: Path) -> dict[str, Any]:
    kind, details = infer_target_type(str(path))
    return {"type": kind, "details": details, "original": str(path)}


def test_apk_file_is_an_android_target(tmp_path: Path) -> None:
    apk = make_apk(tmp_path / "Release.APK")
    assert infer_target_type(str(apk)) == ("android_apk", {"target_apk": str(apk.resolve())})


@pytest.mark.parametrize(
    "target, message",
    [("missing.apk", "APK file not found"), ("./builds/missing.apk", "APK file not found")],
)
def test_missing_apk_is_not_treated_as_a_domain(target: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        infer_target_type(target)


def test_apk_that_is_not_an_archive_is_rejected(tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"not a zip")
    with pytest.raises(ValueError, match="Not a valid APK"):
        infer_target_type(str(apk))


def test_apk_download_url_is_still_a_web_target() -> None:
    kind, _ = infer_target_type("https://example.com/downloads/app.apk")
    assert kind == "web_application"


def test_apks_are_staged_for_the_sandbox_and_named_in_the_task(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(utils.tempfile, "gettempdir", lambda: str(tmp_path / "tmp"))
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    targets = [
        apk_target(make_apk(tmp_path / "a" / "app.apk")),
        apk_target(make_apk(tmp_path / "b" / "app.apk")),
    ]

    (source,) = stage_android_apks(targets, "run")

    staged = tmp_path / "tmp" / "strix_android_apks" / "run"
    assert source == {
        "source_path": str(staged),
        "workspace_subdir": "android-apks",
        "protect_metadata": False,
    }
    assert sorted(p.name for p in staged.iterdir()) == ["app-2.apk", "app.apk"]
    paths = [t["details"]["workspace_path"] for t in targets]
    assert paths == ["/workspace/android-apks/app.apk", "/workspace/android-apks/app-2.apk"]

    config = {"targets": targets}
    task = build_root_task(config)
    assert "Android Apps:" in task
    assert "app-2.apk (Android APK, available at: /workspace/android-apks/app-2.apk)" in task
    assert "`android_static` and `jadx` skills" in task
    assert build_scan_targets(config) == paths
    assert generate_run_name(targets).startswith("app")


def test_staging_without_apks_returns_nothing() -> None:
    assert stage_android_apks([{"type": "web_application", "details": {}}], "run") == []
