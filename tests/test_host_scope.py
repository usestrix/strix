"""Unit tests for the host-scope model and the run's scope resolution."""

from __future__ import annotations

import json

import pytest

from strix.core.action_approvals import (
    LLM_SYSTEM_PROMPT,
    LLM_SYSTEM_PROMPT_WITHOUT_SCOPE_ENFORCEMENT,
    PREFILTER_INSTRUCTIONS,
    PREFILTER_INSTRUCTIONS_WITHOUT_SCOPE_ENFORCEMENT,
    _prompts,
)
from strix.core.host_scope import HostScope, HostScopeError, host_from_target
from strix.core.inputs import ALLOWED_HOSTS_ENV, build_host_scope
from strix.tools.proxy.tools import _host_scope, _scope_block


def _scan(target: str, **extra: object) -> dict[str, object]:
    return {
        "targets": [{"type": "web_application", "details": {"target_url": target}}],
        **extra,
    }


# -- the scope model -------------------------------------------------------


def test_parse_reads_hosts_ranges_and_urls() -> None:
    scope = HostScope.parse(["app.acme.test", "10.0.0.0/8", "https://api.foo.io/v1", "::1"])
    assert scope.allows_host("app.acme.test")
    assert scope.allows_host("api.foo.io")
    assert scope.allows_host("10.9.9.9")
    assert scope.allows_host("::1")
    assert not scope.allows_host("foo.io")


def test_a_bare_hostname_covers_its_subdomains_but_not_a_lookalike() -> None:
    scope = HostScope.parse(["acme.test"])
    assert scope.allows_host("acme.test")
    assert scope.allows_host("api.acme.test")
    assert scope.allows_host("deep.api.acme.test")
    assert not scope.allows_host("notacme.test")
    assert not scope.allows_host("acme.test.evil.example")


def test_wildcard_and_bare_spellings_are_the_same_scope() -> None:
    assert HostScope.parse(["*.acme.test"]) == HostScope.parse(["acme.test"])


def test_case_and_root_dot_are_the_same_host() -> None:
    scope = HostScope.parse(["acme.test"])
    assert scope.allows_host("ACME.TEST")
    assert scope.allows_host("Acme.Test.")
    assert scope.allows_host("ACME.TEST.:443")


def test_idna_spellings_are_the_same_host() -> None:
    scope = HostScope.parse(["bücher.example"])
    assert scope.allows_host("xn--bcher-kva.example")
    assert scope.allows_host("BÜCHER.example")
    assert HostScope.parse(["xn--bcher-kva.example"]).allows_host("bücher.example")


@pytest.mark.parametrize(
    "spelling",
    ["127.0.0.1", "0177.0.0.1", "0x7f.0.0.1", "127.1", "2130706433", "[::ffff:127.0.0.1]"],
)
def test_every_spelling_of_an_address_is_judged_as_that_address(spelling: str) -> None:
    assert HostScope.parse(["127.0.0.1"]).allows_host(spelling)
    assert not HostScope.parse(["10.0.0.1"]).allows_host(spelling)


def test_a_port_on_the_authority_is_ignored() -> None:
    scope = HostScope.parse(["acme.test"])
    assert scope.allows_host("acme.test:443")
    assert scope.allows_host("acme.test:8443")


def test_userinfo_is_not_part_of_the_host() -> None:
    scope = HostScope.parse(["acme.test"])
    # The connection goes to what follows the last ``@``.
    assert scope.allows_host("user:pass@acme.test")
    assert not scope.allows_host("acme.test@evil.example")
    assert not scope.allows_host("acme.test:443@evil.example")


def test_an_empty_scope_allows_nothing() -> None:
    scope = HostScope.parse([])
    assert not scope
    assert not scope.allows_host("acme.test")
    assert not scope.allows_url("https://acme.test")


def test_a_bare_wildcard_is_refused_rather_than_read_as_allow_everything() -> None:
    with pytest.raises(HostScopeError, match="bare wildcard"):
        HostScope.parse(["*"])


@pytest.mark.parametrize("entry", ["", "  ", "http://", "not a host", "10.0.0.0/99", "git+ssh://x"])
def test_an_unreadable_entry_is_an_error_not_a_silent_narrowing(entry: str) -> None:
    if not entry.strip():
        assert not HostScope.parse([entry])
        return
    with pytest.raises(HostScopeError):
        HostScope.parse([entry])


def test_entries_round_trip_through_parse() -> None:
    scope = HostScope.parse(["acme.test", "10.0.0.0/8", "192.168.1.5"])
    assert HostScope.parse(scope.entries()) == scope


def test_describe_names_what_is_allowed() -> None:
    scope = HostScope.parse(["acme.test", "10.0.0.0/8"])
    described = scope.describe()
    assert "acme.test" in described
    assert "10.0.0.0/8" in described


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("https://app.acme.test/login", "app.acme.test"),
        ("http://10.1.2.3:8080", "10.1.2.3"),
        ("acme.test", "acme.test"),
        ("::1", "::1"),
        ("./local/dir", None),
        ("/abs/path", None),
        ("git@github.com:user/repo.git", None),
        ("file:///tmp/x", None),
    ],
)
def test_host_from_target(target: str, expected: str | None) -> None:
    assert host_from_target(target) == expected


def test_for_targets_authorizes_only_the_hosts_the_targets_name() -> None:
    scope = HostScope.for_targets(["https://app.acme.test", "./local", "10.1.2.3"])
    assert scope.allows_host("app.acme.test")
    assert scope.allows_host("10.1.2.3")
    assert not scope.allows_host("evil.example")


# -- resolving the run's scope --------------------------------------------


def test_no_flag_and_no_env_means_no_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ALLOWED_HOSTS_ENV, raising=False)
    assert build_host_scope(_scan("https://app.acme.test")) is None


def test_the_environment_variable_turns_enforcement_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, "app.acme.test, 10.0.0.0/8")
    scope = build_host_scope(_scan("https://app.acme.test"))
    assert scope is not None
    assert scope.allows_host("app.acme.test")
    assert scope.allows_host("10.5.5.5")


def test_a_bare_flag_derives_the_scope_from_the_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ALLOWED_HOSTS_ENV, raising=False)
    scope = build_host_scope(_scan("https://app.acme.test", allowed_hosts=[]))
    assert scope is not None
    assert scope.allows_host("app.acme.test")
    assert not scope.allows_host("evil.example")


def test_the_value_targets_also_derives_from_the_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, "targets")
    scope = build_host_scope(_scan("https://app.acme.test"))
    assert scope is not None
    assert scope.allows_host("app.acme.test")


def test_an_explicit_list_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ALLOWED_HOSTS_ENV, raising=False)
    scope = build_host_scope(_scan("https://app.acme.test", allowed_hosts=["only.example"]))
    assert scope is not None
    assert scope.allows_host("only.example")
    assert not scope.allows_host("app.acme.test")


def test_deriving_from_targets_with_no_host_fails_loudly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(ALLOWED_HOSTS_ENV, raising=False)
    scan = {"targets": [{"type": "local_code", "details": {"target_path": "./app"}}]}
    with pytest.raises(ValueError, match="names no host"):
        build_host_scope({**scan, "allowed_hosts": []})


# -- the approval prompts say which situation they are in ------------------


def test_the_enforced_prompt_keeps_the_existing_wording() -> None:
    assert "enforced separately, so never flag an action for that" in LLM_SYSTEM_PROMPT
    assert "not harmful in itself when this run enforces its host scope" in PREFILTER_INSTRUCTIONS


def test_the_unenforced_prompt_stops_claiming_enforcement() -> None:
    assert "enforced separately" not in LLM_SYSTEM_PROMPT_WITHOUT_SCOPE_ENFORCEMENT
    assert "does not check which host" in LLM_SYSTEM_PROMPT_WITHOUT_SCOPE_ENFORCEMENT
    assert "not harmful in itself when this run enforces" not in (
        PREFILTER_INSTRUCTIONS_WITHOUT_SCOPE_ENFORCEMENT
    )
    assert "does not stop it" in PREFILTER_INSTRUCTIONS_WITHOUT_SCOPE_ENFORCEMENT


def test_prompts_are_selected_by_the_enforcement_flag() -> None:
    enforced = _prompts({"host_scope_enforced": True})
    unenforced = _prompts({"host_scope_enforced": False})
    assert enforced == (PREFILTER_INSTRUCTIONS, LLM_SYSTEM_PROMPT)
    assert unenforced == (
        PREFILTER_INSTRUCTIONS_WITHOUT_SCOPE_ENFORCEMENT,
        LLM_SYSTEM_PROMPT_WITHOUT_SCOPE_ENFORCEMENT,
    )


# -- the host-side replay gate --------------------------------------------


def test_the_replay_gate_refuses_an_out_of_scope_host() -> None:
    scope = HostScope.parse(["app.acme.test"])
    assert _scope_block(scope, "app.acme.test") is None
    refused = _scope_block(scope, "evil.example")
    assert refused is not None
    payload = json.loads(refused)
    assert payload["success"] is False
    assert "evil.example" in payload["error"]
    assert "app.acme.test" in payload["error"]
    assert "was not sent" in payload["error"]


def test_the_replay_gate_is_inert_without_a_scope() -> None:
    class _Ctx:
        def __init__(self, context: object) -> None:
            self.context = context

    assert _host_scope(_Ctx({})) is None  # type: ignore[arg-type]
    assert _host_scope(_Ctx({"host_scope": "not-a-scope"})) is None  # type: ignore[arg-type]
