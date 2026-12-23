"""UTF-8 BOM tolerance for user-authored skills, instructions, and JSON inputs."""

from __future__ import annotations

import io
import json
import sys
from typing import TYPE_CHECKING

import pytest

from strix.config import loader as config_loader
from strix.interface import cli_args
from strix.interface.cloud import http as cloud_http
from strix.interface.cloud.runner import _load_data
from strix.skills import (
    SKILLS_DIR_ENV,
    _parse_skill_content,
    get_available_skills,
    load_skills,
    register_skill_dir,
)
from strix.tools.mcp import loader as mcp_loader


BOM = "\ufeff"
BOM_BYTES = b"\xef\xbb\xbf"

if TYPE_CHECKING:
    from pathlib import Path


def _write_bom(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(BOM_BYTES + text.encode("utf-8"))
    return path


# --- skills ---------------------------------------------------------------


@pytest.fixture
def isolated_skill_dirs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("strix.skills._EXTRA_SKILL_DIRS", [])
    monkeypatch.setattr("strix.skills._PRIORITY_SKILL_DIRS", set())
    monkeypatch.setattr("strix.skills._SKILL_METADATA_CACHE", {})
    monkeypatch.delenv(SKILLS_DIR_ENV, raising=False)


@pytest.mark.usefixtures("isolated_skill_dirs")
def test_skill_with_bom_keeps_frontmatter_metadata_and_body(tmp_path: Path) -> None:
    content = "---\ndescription: BOM skill description\n---\nBody line\n"
    skill_file = _write_bom(tmp_path / "vulnerabilities" / "bom_plain.md", content)
    assert skill_file.read_bytes().startswith(BOM_BYTES)
    register_skill_dir(tmp_path)

    listed = {entry["name"]: entry for entry in get_available_skills()["vulnerabilities"]}
    assert listed["bom_plain"]["description"] == "BOM skill description"
    assert load_skills(["bom_plain"]) == {"bom_plain": "Body line\n"}


@pytest.mark.usefixtures("isolated_skill_dirs")
def test_bom_template_skill_is_rendered(tmp_path: Path) -> None:
    content = (
        "---\ndescription: Template skill\ntemplate: jinja\n---\n"
        "coverage={{ coverage_tools }} images={{ supports_images }}\n"
    )
    _write_bom(tmp_path / "vulnerabilities" / "bom_template.md", content)
    register_skill_dir(tmp_path)

    loaded = load_skills(["bom_template"], supports_images=False, coverage_tools=True)

    assert loaded == {"bom_template": "coverage=True images=False\n"}


def test_parse_skill_content_strips_leading_bom() -> None:
    metadata, body = _parse_skill_content(f"{BOM}---\ndescription: Raw BOM\n---\nBody\n")

    assert metadata == {"description": "Raw BOM"}
    assert body == "Body\n"


# --- CLI instruction file -------------------------------------------------


def test_instruction_file_with_bom_does_not_leak_bom(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_bom(tmp_path / "instructions.txt", "Focus on authentication\nCheck IDOR\n")
    monkeypatch.setattr(
        sys,
        "argv",
        ["strix", "-n", "--target", "https://example.com", "--instruction-file", str(path)],
    )

    args = cli_args.parse_arguments()

    assert args.instruction == "Focus on authentication\nCheck IDOR"
    assert BOM not in (args.user_instruction or "")


# --- persisted JSON configuration ----------------------------------------


def test_saved_cli_config_with_bom_is_read(tmp_path: Path) -> None:
    path = _write_bom(
        tmp_path / "cli-config.json",
        json.dumps({"env": {"STRIX_TELEMETRY": "false", "LLM_TIMEOUT": "600"}}),
    )

    env_block = config_loader._read_env_block(path)

    assert env_block == {"STRIX_TELEMETRY": "false", "LLM_TIMEOUT": "600"}


def test_mcp_config_with_bom_loads_entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STRIX_MCP_ONLY", raising=False)
    monkeypatch.delenv("STRIX_MCP_EXCLUDE", raising=False)
    path = _write_bom(
        tmp_path / "mcp-servers.json",
        json.dumps(
            [{"name": "bom-mcp", "transport": "http", "url": "https://mcp.example.test/mcp"}]
        ),
    )

    configs = mcp_loader.load_user_mcp_configs(path)

    assert [config.name for config in configs] == ["bom-mcp"]


# --- cloud --data inputs --------------------------------------------------


def test_cloud_data_file_with_bom_parses(tmp_path: Path) -> None:
    path = _write_bom(tmp_path / "body.json", json.dumps({"title": "BOM"}))
    assert path.read_bytes().startswith(BOM_BYTES)

    assert _load_data(f"@{path}") == {"title": "BOM"}


def test_cloud_data_from_stdin_strips_bom(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(f'{BOM}{{"title": "From stdin"}}'))

    assert _load_data("-") == {"title": "From stdin"}


def test_cloud_data_rejects_non_object_after_bom_stripped() -> None:
    with pytest.raises(cloud_http.CloudError, match="JSON object"):
        _load_data(f"{BOM}[1, 2, 3]")
