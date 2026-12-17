"""The user's instructions reach every agent through the cached scope block."""

from __future__ import annotations

import pytest

from strix.agents.prompt import render_scope_prompt, render_system_prompt
from strix.core.inputs import build_scope_context
from strix.core.runner import _compose_root_instructions_override, _merge_root_prompt_context
from strix.utils.resource_paths import get_strix_resource_path


def _config(instructions: str) -> dict[str, object]:
    return {
        "targets": [
            {"type": "web_application", "details": {"target_url": "https://app.example.com"}},
        ],
        "user_instructions": instructions,
    }


def test_scope_prompt_renders_instructions_verbatim() -> None:
    brief = "Roles: admin, viewer.\nRule: a coupon works once per account."
    prompt = render_scope_prompt(build_scope_context(_config(brief)))

    assert "USER INSTRUCTIONS (from the user, apply to every agent):" in prompt
    assert f"<user_instructions>\n{brief}\n</user_instructions>" in prompt
    assert "is a lead to verify, not a finding" in prompt


def test_scope_prompt_without_instructions_has_no_block() -> None:
    prompt = render_scope_prompt(build_scope_context(_config("")))

    assert "USER INSTRUCTIONS" not in prompt
    assert "<user_instructions>" not in prompt


def test_instructions_follow_the_cache_point() -> None:
    """Run-constant text after the static prefix keeps the shared cache intact."""
    template = (get_strix_resource_path("agents", "prompts") / "scope.jinja").read_text()

    assert template.index("<cache_point>") < template.index("USER INSTRUCTIONS")


def test_template_syntax_in_instructions_is_not_rendered() -> None:
    prompt = render_scope_prompt(build_scope_context(_config("Header {{ secret }} {% raw %}")))

    assert "Header {{ secret }} {% raw %}" in prompt


def test_child_and_root_prompts_carry_instructions() -> None:
    context = build_scope_context(_config("Rule: invoices stay inside their company."))
    for is_root in (True, False):
        prompt = render_system_prompt(is_root=is_root, system_prompt_context=context)
        assert "Rule: invoices stay inside their company." in prompt
        # The instructions come after the last cache point, with the other per-run text.
        assert prompt.rindex("<cache_point>") < prompt.index("<user_instructions>")


@pytest.mark.parametrize("replace_scan_prompt", [False, True])
def test_root_override_keeps_instructions(replace_scan_prompt: bool) -> None:
    context = build_scope_context(_config("Constraint: no load testing."))
    prompt = _compose_root_instructions_override(
        "Custom root instructions.",
        skills=[],
        scan_mode="quick",
        is_whitebox=False,
        is_diff_scoped=False,
        interactive=False,
        parallel_tool_calls=False,
        system_prompt_context=context,
        supports_images=True,
        report_tool="create_vulnerability_report",
        coverage_tools=True,
        proxy_tools=True,
        replace_scan_prompt=replace_scan_prompt,
    )

    assert prompt is not None
    assert "Constraint: no load testing." in prompt


def test_user_instructions_is_a_reserved_scope_key() -> None:
    context = build_scope_context(_config("Roles: admin."))

    with pytest.raises(ValueError, match="user_instructions"):
        _merge_root_prompt_context(context, {"user_instructions": "other"})
