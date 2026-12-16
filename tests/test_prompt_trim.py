"""The system prompt and report tool carry only what the scan can use."""

from __future__ import annotations

from typing import TYPE_CHECKING

from strix.agents import factory
from strix.agents.prompt import render_system_prompt
from strix.core.runner import has_source_targets
from strix.interface.utils import is_whitebox_scan
from strix.tools.reporting.tool import create_vulnerability_report


if TYPE_CHECKING:
    import pytest


def _report_tool(**kwargs: object) -> object:
    agent = factory.build_strix_agent(is_root=False, **kwargs)  # type: ignore[arg-type]
    return next(t for t in agent.tools if t.name == "create_vulnerability_report")


def test_cvss40_scan_drops_the_31_format_but_keeps_the_impact_rules() -> None:
    tool = factory._report_tool_for_scan(
        create_vulnerability_report, cvss_version="4.0", has_source=False
    )

    assert "**CVSS 4.0 vector**" in tool.description
    assert "Derive the vector from the demonstrated attack" in tool.description
    assert "**CVSS calibration**" in tool.description
    assert "**CVSS 3.1 breakdown**" not in tool.description
    assert '"attack_vector": "N"' not in tool.description
    assert "For 3.1 the keys are" not in tool.description


def test_cvss31_scan_drops_the_40_vector_format() -> None:
    tool = factory._report_tool_for_scan(
        create_vulnerability_report, cvss_version="3.1", has_source=True
    )

    assert "**CVSS 4.0 vector**" not in tool.description
    assert "**CVSS 3.1 breakdown**" in tool.description
    assert "For 3.1 the keys are" in tool.description
    assert '"attack_vector": "N"' in tool.description
    assert "**White-box requirement**" in tool.description


def test_black_box_scan_drops_source_patch_rules_but_keeps_the_fields() -> None:
    tool = factory._report_tool_for_scan(
        create_vulnerability_report, cvss_version="4.0", has_source=False
    )
    properties = tool.params_json_schema["properties"]

    assert "**White-box requirement**" not in tool.description
    for name in ("code_locations", "fix_verification", "fix_pr_body"):
        assert "no source code" in properties[name]["description"]
    assert "fix_before" not in str(properties)
    # The original tool is untouched.
    assert "fix_before" in str(create_vulnerability_report.params_json_schema)


def test_exchange_id_rules_stay_on_the_exchange_id_field() -> None:
    properties = create_vulnerability_report.params_json_schema["properties"]

    assert "fix_before" not in properties["http_exchange_ids"]["description"]
    assert "fix_before" in properties["code_locations"]["description"]
    assert "Never invent IDs" in properties["http_exchange_ids"]["description"]


def test_agents_get_the_trimmed_report_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(factory, "get_cvss_version", lambda: "4.0")

    black_box = _report_tool(is_whitebox=False)
    white_box = _report_tool(is_whitebox=True)

    assert "**White-box requirement**" not in black_box.description  # type: ignore[attr-defined]
    assert "**White-box requirement**" in white_box.description  # type: ignore[attr-defined]


def test_white_box_prompt_blocks_only_render_with_source() -> None:
    black_box = render_system_prompt(is_whitebox=False)
    white_box = render_system_prompt(is_whitebox=True)

    assert "WHITE-BOX TESTING (code provided)" not in black_box
    assert "WHITE-BOX TESTING - PHASE 1" not in black_box
    assert "WHITE-BOX TESTING (code provided)" in white_box
    assert "WHITE-BOX TESTING - PHASE 1" in white_box


def test_root_role_details_only_render_for_the_root() -> None:
    root = render_system_prompt(is_root=True)
    child = render_system_prompt(is_root=False)

    assert "ROOT AGENT ROLE:" in root
    assert "ROOT AGENT ROLE:" not in child
    assert "you, a subagent, do the substantive testing" in child


def test_prompt_points_at_the_shipped_wordlists() -> None:
    prompt = render_system_prompt()

    assert "Currently empty" not in prompt
    assert "/usr/share/seclists" in prompt


def test_a_cloned_repository_counts_as_source_code() -> None:
    assert has_source_targets([{"type": "repository", "details": {}}])
    assert has_source_targets([{"type": "local_code", "details": {}}])
    assert not has_source_targets([{"type": "web_application", "details": {}}])
    assert is_whitebox_scan([{"type": "repository", "details": {}}])
