"""Tests for .strixignore decoding and sensitive credential-file exclusions."""

from __future__ import annotations

import zipfile
from typing import TYPE_CHECKING

import pytest

from strix.interface.cloud import source_upload
from strix.interface.cloud.http import CloudError


if TYPE_CHECKING:
    from pathlib import Path


BOM_BYTES = b"\xef\xbb\xbf"

NEW_CREDENTIAL_PATHS = (
    # Credential stores that were previously uploaded even with hidden files enabled.
    ".config/gh/hosts.yml",
    ".config/hub",
    ".config/rclone/rclone.conf",
    ".config/containers/auth.json",
    ".config/git/credentials",
    ".azure/msal_token_cache.json",
    ".m2/settings.xml",
    ".m2/settings-security.xml",
    ".cargo/credentials.toml",
    ".cargo/credentials",
    ".gem/credentials",
    ".terraform.d/credentials.tfrc.json",
    # Secret-bearing filenames without a hidden directory.
    ".htpasswd",
    ".pgpass",
    ".s3cfg",
    "config/credentials.yaml",
    "config/credentials.toml",
    "config/credentials.txt",
    "keys/prod.ppk",
    "keys/authkey.p8",
    "secrets/vault.kdbx",
)

REGULAR_SOURCE_PATHS = (
    "app.py",
    "src/credentials.py",
    "web/credentials.ts",
)


def _write_source(root: Path, relative_paths: tuple[str, ...]) -> None:
    for relative in relative_paths:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("content\n", encoding="utf-8")


def _selected_names(source: Path, *, include_hidden: bool, include_sensitive: bool) -> set[str]:
    manifest = source_upload.select_source(
        source,
        include_hidden=include_hidden,
        include_sensitive=include_sensitive,
        include_archives=False,
        exclude=[],
    )
    return {item.archive_name for item in manifest.files}


# --- .strixignore BOM handling --------------------------------------------


def test_strixignore_with_bom_still_excludes_its_first_pattern(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text("print('safe')\n", encoding="utf-8")
    (source / "ignored.txt").write_text("do not upload\n", encoding="utf-8")
    (source / ".strixignore").write_bytes(BOM_BYTES + b"ignored.txt\n")

    manifest = source_upload.select_source(
        source,
        include_hidden=False,
        include_sensitive=False,
        include_archives=False,
        exclude=[],
    )

    assert [item.archive_name for item in manifest.files] == ["app.py"]
    assert manifest.excluded["user_pattern"] == 1


def test_prepare_source_with_bom_strixignore_keeps_pattern_out_of_archive(
    tmp_path: Path,
) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text("print('safe')\n", encoding="utf-8")
    (source / "ignored.txt").write_text("do not upload\n", encoding="utf-8")
    (source / ".strixignore").write_bytes(BOM_BYTES + b"ignored.txt\n")

    bundle = source_upload.prepare_source(
        str(source),
        include_hidden=False,
        include_sensitive=False,
        include_archives=False,
        exclude=[],
    )
    try:
        assert [item.archive_name for item in bundle.manifest.files] == ["app.py"]
        with zipfile.ZipFile(bundle.archive_path) as archive:
            assert archive.namelist() == ["app.py"]
    finally:
        source_upload.remove_bundle(bundle)


def test_strixignore_with_bom_still_rejects_negated_patterns(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text("print('safe')\n", encoding="utf-8")
    (source / ".strixignore").write_bytes(BOM_BYTES + b"!keep.txt\n")

    with pytest.raises(CloudError, match="negated patterns are not supported"):
        source_upload.select_source(
            source,
            include_hidden=False,
            include_sensitive=False,
            include_archives=False,
            exclude=[],
        )


def test_strixignore_bom_with_comment_line_still_applies_following_patterns(
    tmp_path: Path,
) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text("print('safe')\n", encoding="utf-8")
    (source / "ignored.txt").write_text("do not upload\n", encoding="utf-8")
    (source / ".strixignore").write_bytes(BOM_BYTES + b"# saved by a Windows editor\nignored.txt\n")

    manifest = source_upload.select_source(
        source,
        include_hidden=False,
        include_sensitive=False,
        include_archives=False,
        exclude=[],
    )

    assert [item.archive_name for item in manifest.files] == ["app.py"]
    assert manifest.excluded["user_pattern"] == 1


# --- sensitive credential files -------------------------------------------


def test_well_known_credential_files_are_excluded_by_default(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    _write_source(source, NEW_CREDENTIAL_PATHS + REGULAR_SOURCE_PATHS)

    manifest = source_upload.select_source(
        source,
        include_hidden=True,
        include_sensitive=False,
        include_archives=False,
        exclude=[],
    )

    assert {item.archive_name for item in manifest.files} == set(REGULAR_SOURCE_PATHS)
    assert manifest.excluded["sensitive_filename"] == len(NEW_CREDENTIAL_PATHS)


def test_credential_files_partially_uploaded_without_hidden_opt_in(tmp_path: Path) -> None:
    # Without --include-hidden only the non-hidden credential files could be
    # uploaded; every one of those must still be caught as sensitive.
    source = tmp_path / "src"
    source.mkdir()
    _write_source(source, NEW_CREDENTIAL_PATHS + REGULAR_SOURCE_PATHS)

    manifest = source_upload.select_source(
        source,
        include_hidden=False,
        include_sensitive=False,
        include_archives=False,
        exclude=[],
    )

    selected = {item.archive_name for item in manifest.files}
    assert set(REGULAR_SOURCE_PATHS) <= selected
    assert not selected & {
        ".htpasswd",
        ".pgpass",
        ".s3cfg",
        "config/credentials.yaml",
        "config/credentials.toml",
        "config/credentials.txt",
        "keys/prod.ppk",
        "keys/authkey.p8",
        "secrets/vault.kdbx",
    }
    # The three dot-prefixed names are excluded as "hidden" in this mode; the
    # six non-hidden credential files are caught as sensitive filenames.
    assert manifest.excluded["sensitive_filename"] == 6


def test_include_sensitive_opts_back_in_to_credential_files(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    _write_source(source, NEW_CREDENTIAL_PATHS + REGULAR_SOURCE_PATHS)

    manifest = source_upload.select_source(
        source,
        include_hidden=True,
        include_sensitive=True,
        include_archives=False,
        exclude=[],
    )

    selected = {item.archive_name for item in manifest.files}
    assert set(NEW_CREDENTIAL_PATHS) <= selected
    assert manifest.excluded["sensitive_filename"] == 0
