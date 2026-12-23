# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
import hashlib
import io
import json
import platform
import sys
import tarfile
import time
from pathlib import Path
from typing import Self

import pytest
import requests
from rich.console import Console

from strix.fork_version import FORK_VERSION, display_version
from strix.interface import cli_args, update_check


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_check, "_CACHE_PATH", tmp_path / "update-check.json")
    monkeypatch.setattr(update_check, "_background_thread", None)
    monkeypatch.delenv("STRIX_NO_UPDATE_CHECK", raising=False)
    for key in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "BUILDKITE", "CIRCLECI"):
        monkeypatch.delenv(key, raising=False)


@pytest.mark.parametrize(
    ("latest", "current", "expected"),
    [
        ("1.2.0", "1.1.0", True),
        ("1.1.0", "1.1.0", False),
        ("1.0.9", "1.1.0", False),
        ("2.0.0", "1.99.99", True),
        ("1.10.0", "1.9.0", True),
        ("v1.2.0", "1.1.0", True),
        ("not-a-version", "1.1.0", False),
        ("1.2.0", "unknown", False),
    ],
)
def test_is_newer(latest: str, current: str, expected: bool) -> None:
    assert update_check._is_newer(latest, current) is expected


def test_get_available_update_from_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps({"latest_version": "9.9.9", "checked_at": time.time()})
    )
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    assert update_check.get_available_update() == "9.9.9"


def test_get_available_update_up_to_date(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps({"latest_version": "1.0.0", "checked_at": time.time()})
    )
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    assert update_check.get_available_update() is None


def test_get_available_update_disabled_by_env(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps({"latest_version": "9.9.9", "checked_at": time.time()})
    )
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    monkeypatch.setenv("STRIX_NO_UPDATE_CHECK", "1")
    assert update_check.get_available_update() is None


def test_get_available_update_disabled_in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps({"latest_version": "9.9.9", "checked_at": time.time()})
    )
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    monkeypatch.setenv("CI", "true")
    assert update_check.get_available_update() is None


def test_get_available_update_corrupt_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text("{not json")
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    assert update_check.get_available_update() is None


def test_background_check_skipped_when_fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps({"latest_version": "1.0.0", "checked_at": time.time()})
    )
    called = False

    def fake_refresh() -> None:
        nonlocal called
        called = True

    monkeypatch.setattr(update_check, "_refresh_cache", fake_refresh)
    update_check.start_background_check()
    assert update_check._background_thread is None
    assert called is False


def test_background_check_runs_when_stale(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps({"latest_version": "1.0.0", "checked_at": time.time() - 2 * 24 * 60 * 60})
    )
    monkeypatch.setattr(update_check, "_fetch_latest_version", lambda: "1.2.3")
    update_check.start_background_check()
    assert update_check._background_thread is not None
    update_check._background_thread.join(timeout=5)
    cache = json.loads(update_check._CACHE_PATH.read_text())
    assert cache["latest_version"] == "1.2.3"


def test_skipped_version_suppresses_update(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps({"latest_version": "9.9.9", "checked_at": time.time()})
    )
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    update_check.skip_version("9.9.9")
    assert update_check.get_available_update() is None
    assert update_check.get_available_update(respect_skip=False) == "9.9.9"


def test_newer_release_overrides_skipped_version(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps(
            {"latest_version": "9.9.10", "checked_at": time.time(), "skipped_version": "9.9.9"}
        )
    )
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    assert update_check.get_available_update() == "9.9.10"


def test_write_cache_preserves_existing_fields() -> None:
    update_check.skip_version("9.9.9")
    update_check._write_cache(latest_version="1.2.3", checked_at=123.0)
    cache = json.loads(update_check._CACHE_PATH.read_text())
    assert cache == {"latest_version": "1.2.3", "checked_at": 123.0, "skipped_version": "9.9.9"}


def test_get_upgrade_command_all_methods() -> None:
    assert update_check.get_upgrade_command("binary") == "strix --update"
    assert update_check.get_upgrade_command("pipx") == "pipx upgrade strix-agent"
    assert update_check.get_upgrade_command("uv") == "uv tool upgrade strix-agent"
    assert update_check.get_upgrade_command("pip") == "pip install --upgrade strix-agent"


def test_self_update_non_binary_prints_command(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_check, "is_binary_install", lambda: False)
    buffer = io.StringIO()
    assert update_check.self_update(Console(file=buffer)) is False
    assert "upgrade" in buffer.getvalue()


def test_self_update_already_latest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_check, "is_binary_install", lambda: True)
    monkeypatch.setattr(update_check, "_fetch_latest_version", lambda: "1.0.0")
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    assert update_check.self_update() is True


def test_restart_env_strips_pyinstaller_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("_MEIPASS2", "/stale/_MEIold")
    monkeypatch.setenv("_PYI_APPLICATION_HOME_DIR", "/stale/_MEIold")
    monkeypatch.setenv("_PYI_ARCHIVE_FILE", "/old/strix")
    monkeypatch.setenv("_PYI_PARENT_PROCESS_LEVEL", "1")
    monkeypatch.setenv("SOME_OTHER_VAR", "kept")

    env = update_check.restart_env()

    assert "SOME_OTHER_VAR" in env
    assert "_MEIPASS2" not in env
    assert not any(key.startswith("_PYI_") for key in env)


def test_restart_env_restores_library_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LD_LIBRARY_PATH", "/stale/_MEIold/lib")
    monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/usr/lib/custom")
    monkeypatch.setenv("DYLD_LIBRARY_PATH", "/stale/_MEIold/lib")
    monkeypatch.delenv("DYLD_LIBRARY_PATH_ORIG", raising=False)

    env = update_check.restart_env()

    assert env["LD_LIBRARY_PATH"] == "/usr/lib/custom"
    assert "LD_LIBRARY_PATH_ORIG" not in env
    assert "DYLD_LIBRARY_PATH" not in env


def test_sha256_file(tmp_path: Path) -> None:
    path = tmp_path / "blob"
    path.write_bytes(b"strix")
    assert update_check._sha256_file(path) == hashlib.sha256(b"strix").hexdigest()


@pytest.mark.parametrize(
    ("system", "machine", "expected"),
    [
        ("Linux", "x86_64", "linux-x86_64"),
        ("Linux", "aarch64", "linux-arm64"),
        ("Linux", "arm64", "linux-arm64"),
        ("Darwin", "arm64", "macos-arm64"),
        ("Darwin", "riscv64", None),
    ],
)
def test_release_target(
    monkeypatch: pytest.MonkeyPatch,
    system: str,
    machine: str,
    expected: str | None,
) -> None:
    monkeypatch.setattr(platform, "system", lambda: system)
    monkeypatch.setattr(platform, "machine", lambda: machine)

    assert update_check._release_target() == expected


def test_self_update_uses_linux_arm64_release(monkeypatch: pytest.MonkeyPatch) -> None:
    requested_update: list[tuple[str, str]] = []

    def record_download(version: str, target: str, _console: Console) -> bool:
        requested_update.append((version, target))
        return True

    monkeypatch.setattr(update_check, "is_binary_install", lambda: True)
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(update_check, "_download_and_replace", record_download)

    assert update_check.self_update(Console(file=io.StringIO()), version="1.1.0") is True
    assert requested_update == [("1.1.0", "linux-arm64")]


def _fake_release(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    """A fake release archive served by a patched requests.get; returns (exe, sha256)."""
    version, target = "1.1.0", "linux-x86_64"
    binary = tmp_path / "build" / f"strix-{version}-{target}"
    binary.parent.mkdir()
    binary.write_bytes(b"#!/bin/sh\necho new\n")
    archive = tmp_path / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(binary, arcname=binary.name)
    payload = archive.read_bytes()

    class _Response:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def raise_for_status(self) -> None:
            return None

        def iter_content(self, chunk_size: int) -> list[bytes]:
            return [payload[i : i + chunk_size] for i in range(0, len(payload), chunk_size)]

    exe = tmp_path / "bin" / "strix"
    exe.parent.mkdir()
    exe.write_bytes(b"old")
    monkeypatch.setattr(requests, "get", lambda *_a, **_k: _Response())
    monkeypatch.setattr(sys, "executable", str(exe))
    return exe, hashlib.sha256(payload).hexdigest()


def test_missing_checksum_warns_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe, _digest = _fake_release(tmp_path, monkeypatch)
    monkeypatch.delenv(update_check.REQUIRE_CHECKSUM_ENV, raising=False)
    monkeypatch.setattr(update_check, "_fetch_asset_digest", lambda *_a: None)
    out = io.StringIO()

    assert update_check._download_and_replace("1.1.0", "linux-x86_64", Console(file=out))
    assert exe.read_bytes().startswith(b"#!/bin/sh")
    assert "skipping verification" in out.getvalue()


def test_missing_checksum_aborts_when_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe, _digest = _fake_release(tmp_path, monkeypatch)
    monkeypatch.setenv(update_check.REQUIRE_CHECKSUM_ENV, "1")
    monkeypatch.setattr(update_check, "_fetch_asset_digest", lambda *_a: None)

    with pytest.raises(RuntimeError, match="refusing to install an unverified binary"):
        update_check._download_and_replace("1.1.0", "linux-x86_64", Console(file=io.StringIO()))
    assert exe.read_bytes() == b"old"


def test_matching_checksum_installs_when_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe, digest = _fake_release(tmp_path, monkeypatch)
    monkeypatch.setenv(update_check.REQUIRE_CHECKSUM_ENV, "true")
    monkeypatch.setattr(update_check, "_fetch_asset_digest", lambda *_a: digest)

    assert update_check._download_and_replace("1.1.0", "linux-x86_64", Console(file=io.StringIO()))
    assert exe.read_bytes().startswith(b"#!/bin/sh")


def test_wrong_checksum_always_aborts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe, _digest = _fake_release(tmp_path, monkeypatch)
    monkeypatch.delenv(update_check.REQUIRE_CHECKSUM_ENV, raising=False)
    monkeypatch.setattr(update_check, "_fetch_asset_digest", lambda *_a: "0" * 64)

    with pytest.raises(RuntimeError, match="checksum mismatch"):
        update_check._download_and_replace("1.1.0", "linux-x86_64", Console(file=io.StringIO()))
    assert exe.read_bytes() == b"old"


@pytest.mark.parametrize("bad", ["1.1.0/../../evil", "latest", "1.1", "1.1.0 ", "v1.1.0"])
def test_self_update_rejects_invalid_versions(bad: str, monkeypatch: pytest.MonkeyPatch) -> None:
    called: list[str] = []
    monkeypatch.setattr(update_check, "is_binary_install", lambda: True)
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")

    def record(version: str, *_args: object) -> bool:
        called.append(version)
        return True

    monkeypatch.setattr(update_check, "_download_and_replace", record)
    out = io.StringIO()

    assert update_check.self_update(Console(file=out), version=bad) is False
    assert called == []
    assert "invalid version" in out.getvalue()


@pytest.mark.parametrize(
    ("digest", "expected"),
    [
        ("sha256:" + "A" * 64, "a" * 64),
        ("sha256:abc", None),
        ("md5:" + "a" * 32, None),
        ("", None),
    ],
)
def test_asset_digest_must_be_a_sha256(
    digest: str, expected: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Response:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, object]:
            return {"assets": [{"name": "strix.tar.gz", "digest": digest}]}

    monkeypatch.setattr(requests, "get", lambda *_a, **_k: _Response())
    assert update_check._fetch_asset_digest("1.1.0", "strix.tar.gz") == expected


@pytest.mark.parametrize(
    ("value", "disabled"),
    [
        ("1", True),
        ("true", True),
        ("0", False),
        ("false", False),
        ("", False),
        ("yes please", False),
    ],
)
def test_no_update_check_flag_parses_like_other_flags(
    value: str, disabled: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "BUILDKITE", "CIRCLECI"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("STRIX_NO_UPDATE_CHECK", value)
    assert update_check._is_disabled() is disabled


def test_version_with_trailing_newline_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_check, "is_binary_install", lambda: True)
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    assert update_check.self_update(Console(file=io.StringIO()), version="1.1.0\n") is False


def test_version_flag_shows_fork_version_but_update_check_compares_upstream(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert display_version("1.8.1") == f"{FORK_VERSION} (upstream 1.8.1)"
    monkeypatch.setattr(cli_args, "get_version", lambda: "1.8.1")
    monkeypatch.setattr(sys, "argv", ["strix", "--version"])
    with pytest.raises(SystemExit):
        cli_args.parse_arguments()
    assert capsys.readouterr().out.strip() == f"amberowl {FORK_VERSION} (upstream 1.8.1)"
    assert "fork" not in update_check.get_version()
