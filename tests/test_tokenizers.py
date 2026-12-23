"""LiteLLM's tokenizer files are used from disk, also where its package holds them damaged."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from strix import _tokenizers


NAME = "9b5ad71b2ce5302211f9c61530b329a4922fc6a4"


@pytest.fixture
def shipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "litellm" / "litellm_core_utils" / "tokenizers"
    folder.mkdir(parents=True)
    (folder / NAME).write_bytes(b"IQ== 0\r\nIg== 1\r\n")
    (folder / "anthropic_tokenizer.json").write_bytes(b"{}")
    spec = SimpleNamespace(submodule_search_locations=[str(tmp_path / "litellm")])
    monkeypatch.setattr(_tokenizers.importlib.util, "find_spec", lambda _name: spec)
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv(_tokenizers._CACHE_DIR, "")
    return folder


def test_the_files_get_their_line_ends_back(shipped: Path, tmp_path: Path) -> None:
    _tokenizers.use_repaired_tokenizers()

    repaired = tmp_path / "home" / ".strix" / "tokenizers"
    assert os.environ[_tokenizers._CACHE_DIR] == str(repaired)
    assert [file.name for file in repaired.iterdir()] == [NAME]
    assert (repaired / NAME).read_bytes() == b"IQ== 0\nIg== 1\n"
    assert (shipped / NAME).read_bytes().count(b"\r\n") == 2


@pytest.mark.usefixtures("shipped")
def test_a_folder_chosen_by_the_user_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(_tokenizers._CACHE_DIR, "/my/own")
    _tokenizers.use_repaired_tokenizers()
    assert os.environ[_tokenizers._CACHE_DIR] == "/my/own"


@pytest.mark.usefixtures("shipped")
def test_a_home_that_cannot_be_written_changes_nothing(tmp_path: Path) -> None:
    (tmp_path / "home").write_text("a file, not a folder")
    _tokenizers.use_repaired_tokenizers()
    assert os.environ[_tokenizers._CACHE_DIR] == ""


@pytest.mark.usefixtures("shipped")
def test_a_start_without_a_home_folder_works(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_home() -> Path:
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "home", no_home)
    _tokenizers.use_repaired_tokenizers()
    assert os.environ[_tokenizers._CACHE_DIR] == ""
