"""The system prompt and report tool carry only what the scan can use."""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from strix.agents import factory
from strix.agents.prompt import render_system_prompt
from strix.core.runner import has_source_targets
from strix.interface.utils import is_whitebox_scan
from strix.tools.reporting.tool import create_dependency_report, create_vulnerability_report


if TYPE_CHECKING:
    from agents import FunctionTool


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


@pytest.mark.parametrize("has_source", [False, True])
def test_a_cvss40_scan_reads_only_40_metric_names(has_source: bool) -> None:
    text = factory._report_tool_for_scan(
        create_vulnerability_report, cvss_version="4.0", has_source=has_source
    ).description

    assert not re.search(r"``(?:C|I|A):[NLH]``|``S:[UC]``", text)
    for name in ("attack_complexity", "privileges_required", "user_interaction"):
        assert name not in text
    assert "``VC:H`` requires total" in text
    assert "``VC:H`` /\n  ``VI:H`` require proof" in text
    assert "Set ``SC``/``SI``/``SA`` above ``N`` only when exploitation" in text
    assert "``PR:N`` with ``AC:L`` and ``AT:N`` as if" in text
    assert "``AT`` / ``UI`` instead of assuming" in text
    assert "The impact rules below" not in text
    assert ("Nice to have: for code findings" in text) is has_source


def test_a_cvss40_scan_can_still_read_how_to_pass_a_31_rating() -> None:
    tool = factory._report_tool_for_scan(
        create_vulnerability_report, cvss_version="4.0", has_source=True
    )

    text = tool.params_json_schema["properties"]["cvss_breakdown"]["description"]
    for metric in ("attack_vector", "attack_complexity", "privileges_required"):
        assert metric in text
    assert "``scope`` (U/C)" in text


def test_a_cvss31_scan_keeps_the_31_metric_names() -> None:
    text = factory._report_tool_for_scan(
        create_vulnerability_report, cvss_version="3.1", has_source=False
    ).description

    assert "``C:H`` requires total" in text
    assert "Use ``S:C`` only when" in text
    assert "``VC:" not in text


def test_every_replaced_text_is_still_in_the_tool() -> None:
    """A reworded docstring must not silently switch a replacement off."""
    report = create_vulnerability_report.description
    for name in (
        "_CVSS31_KEYS",
        "_CVSS31_FORMAT",
        "_CVSS31_EXAMPLE",
        "_CVSS40_FORMAT",
        "_CVSS40_MAPPING",
        "_WHITEBOX_REQUIREMENT",
        "_GIT_BLAME_NOTE",
    ):
        assert len(getattr(factory, name).findall(report)) == 1, name
    for old, _ in factory._CVSS40_NAMES[:3]:
        assert report.count(old) == 1, old
    for name in ("_REACHABILITY_VERDICTS", "_CONTEXTUAL_RATING"):
        assert len(getattr(factory, name).findall(create_dependency_report.description)) == 1, name


@pytest.mark.parametrize("cvss_version", ["4.0", "3.1"])
@pytest.mark.parametrize("has_source", [False, True])
def test_the_rules_for_filing_survive_every_trim(cvss_version: str, has_source: bool) -> None:
    text = factory._report_tool_for_scan(
        create_vulnerability_report, cvss_version=cvss_version, has_source=has_source
    ).description

    for rule in (
        "**When to file**",
        "**When NOT to file**",
        "**Reporting and severity gate**",
        "**deduplication**",
        "**Counterevidence pass (required before filing)**",
        "**Report output rules**",
        "Derive the vector from the demonstrated attack",
        "**Don't presuppose a separate compromise.**",
        "**Reserve ``H`` impact for demonstrated broad impact.**",
        "**Model required position and interaction honestly.**",
        "Always prefer the most specific child CWE",
    ):
        assert rule in text


def test_black_box_dependency_report_drops_the_code_trace_rules() -> None:
    original = copy.deepcopy(create_dependency_report.params_json_schema)

    tool = factory._dependency_tool_without_source(create_dependency_report)

    assert "``not_applicable``" not in tool.description
    assert "contextual_cvss_breakdown" not in tool.description
    assert "use reachability ``undetermined``" in tool.description
    assert "**It is filed as informational.**" in tool.description
    assert "**Proving it.**" in tool.description
    assert "rejects a report without it or without evidence" in tool.description
    properties = tool.params_json_schema["properties"]
    assert properties["reachability_evidence"]["description"].startswith("**Required.** What you")
    for name in ("contextual_cvss_breakdown", "code_locations", "fix_verification"):
        assert properties[name]["description"].endswith("omit it.")
    assert properties.keys() == original["properties"].keys()
    assert tool.params_json_schema["required"] == original["required"]
    assert create_dependency_report.params_json_schema == original


def test_every_reworded_field_exists_in_a_report_tool() -> None:
    report = create_vulnerability_report.params_json_schema["properties"]
    dependency = create_dependency_report.params_json_schema["properties"]

    assert "cvss_breakdown" in report
    assert set(factory._SOURCE_ONLY_FIELDS) <= report.keys() | dependency.keys()


@pytest.mark.parametrize("is_whitebox", [False, True])
def test_only_scans_with_source_get_the_verdict_definitions(is_whitebox: bool) -> None:
    agent = factory.build_strix_agent(is_root=False, is_whitebox=is_whitebox)
    tools: dict[str, FunctionTool] = {t.name: t for t in agent.tools}  # type: ignore[misc]

    has_verdicts = "``not_reachable`` — " in tools["create_dependency_report"].description
    assert has_verdicts is is_whitebox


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


@pytest.mark.parametrize(
    ("path", "names"),
    [
        ("agents/prompts/system_prompt.jinja", ("set SC/SI/SA above N (3.1: Scope Changed)",)),
        ("skills/analysis/severity_calibration.md", ("`PR`, `AC` and `AT`", "`VC:H`", "`C:H`")),
        (
            "skills/vulnerabilities/information_disclosure.md",
            ("VC:L (3.1: C:L)", "VC:N (3.1: C:N)"),
        ),
    ],
)
def test_rating_rules_name_the_metrics_of_both_cvss_versions(
    path: str, names: tuple[str, ...]
) -> None:
    text = (Path(factory.__file__).parents[1] / path).read_text(encoding="utf-8")

    for name in names:
        assert name in text
