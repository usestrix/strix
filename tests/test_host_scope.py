"""Unit tests for the host-scope model and the run's scope resolution."""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import TYPE_CHECKING

import pytest

from strix.core.action_approvals import (
    LLM_SYSTEM_PROMPT,
    LLM_SYSTEM_PROMPT_WITHOUT_SCOPE_ENFORCEMENT,
    PREFILTER_INSTRUCTIONS,
    PREFILTER_INSTRUCTIONS_WITHOUT_SCOPE_ENFORCEMENT,
    _prompts,
)
from strix.core.host_scope import HostScope, HostScopeError, host_from_target
from strix.core.inputs import (
    ALLOWED_HOSTS_ENV,
    build_host_scope,
    normalize_allowed_hosts,
    restore_allowed_hosts,
)
from strix.core.runner import _require_enforceable_scope
from strix.interface import scan_setup
from strix.interface.tui.runtime import build_interactive_scan_config
from strix.report.writer import read_run_record, write_run_record
from strix.runtime import caido_bootstrap, egress
from strix.runtime.session_manager import (
    _caido_ports,
    _container_proxy_url,
    _sandbox_environment,
)
from strix.tools.proxy.tools import _host_scope, _scope_block


if TYPE_CHECKING:
    from pathlib import Path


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


# -- the scope survives every path that carries it ------------------------
#
# Each test below states the property a review finding named, feeds the input
# shape it described, and asserts the scope that comes out the other side.


def test_a_command_line_scope_round_trips_through_the_run_record() -> None:
    # What --allowed-hosts produces on the command line is a string, including
    # the empty string for the bare flag. Whatever is stored must read back as
    # the same scope.
    for supplied, expected in [
        ("app.acme.test,api.acme.test", ["app.acme.test", "api.acme.test"]),
        ("", []),
        ("app.acme.test", ["app.acme.test"]),
        (["app.acme.test"], ["app.acme.test"]),
    ]:
        stored = normalize_allowed_hosts(supplied)
        assert stored == expected
        assert restore_allowed_hosts({"allowed_hosts": stored}) == expected
        # A record written by an older version holds the raw string form.
        assert restore_allowed_hosts({"allowed_hosts": supplied}) == expected


def test_a_resumed_run_rebuilds_the_same_scope_it_was_started_with(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(ALLOWED_HOSTS_ENV, raising=False)
    for supplied in ["app.acme.test,api.acme.test", ""]:
        started = build_host_scope(_scan("https://app.acme.test/", allowed_hosts=supplied))
        assert started is not None
        resumed = build_host_scope(
            _scan(
                "https://app.acme.test/",
                allowed_hosts=restore_allowed_hosts(
                    {"allowed_hosts": normalize_allowed_hosts(supplied)},
                ),
            ),
        )
        assert resumed is not None, f"resume dropped the scope supplied as {supplied!r}"
        assert resumed == started


def test_a_record_without_the_field_resumes_unscoped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ALLOWED_HOSTS_ENV, raising=False)
    assert restore_allowed_hosts({}) is None
    assert restore_allowed_hosts({"allowed_hosts": None}) is None


def test_a_scope_added_on_resume_is_kept_for_the_next_resume(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(scan_setup, "run_dir_for", lambda _name: tmp_path)
    # What an unscoped first run records.
    write_run_record(
        tmp_path,
        {"run_id": "r1", "run_name": "r1", "status": "running", "allowed_hosts": None},
    )

    # First resume supplies the scope on the command line.
    scan_setup.prepare_run(argparse.Namespace(resume="r1", allowed_hosts="app.acme.test"))
    assert read_run_record(tmp_path)["allowed_hosts"] == ["app.acme.test"]

    # Second resume supplies nothing: load_resume_state restored the recorded
    # scope, and it is left as it is.
    scan_setup.prepare_run(argparse.Namespace(resume="r1", allowed_hosts=["app.acme.test"]))
    assert read_run_record(tmp_path)["allowed_hosts"] == ["app.acme.test"]

    # The other recorded fields are untouched.
    assert read_run_record(tmp_path)["status"] == "running"


def test_a_resume_without_a_scope_does_not_erase_a_recorded_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(scan_setup, "run_dir_for", lambda _name: tmp_path)
    write_run_record(tmp_path, {"run_id": "r1", "allowed_hosts": ["app.acme.test"]})
    # args.allowed_hosts here is what load_resume_state restored, so it is the
    # recorded scope, not None.
    scan_setup.prepare_run(argparse.Namespace(resume="r1", allowed_hosts=["app.acme.test"]))
    assert read_run_record(tmp_path)["allowed_hosts"] == ["app.acme.test"]


def test_the_interactive_config_carries_the_host_allowlist() -> None:
    def _args(allowed_hosts: object) -> argparse.Namespace:
        return argparse.Namespace(
            run_name="interactive-run",
            targets_info=[
                {"type": "web_application", "details": {"target_url": "https://app.acme.test/"}},
            ],
            instruction=None,
            diff_scope=None,
            scan_mode="deep",
            local_sources=None,
            scope_mode="auto",
            diff_base=None,
            user_explicit_instruction="",
            allowed_hosts=allowed_hosts,
        )

    explicit = build_interactive_scan_config(_args("app.acme.test"))
    assert explicit["non_interactive"] is False
    assert explicit["allowed_hosts"] == ["app.acme.test"]
    scope = build_host_scope(explicit)
    assert scope is not None
    assert scope.allows_host("app.acme.test")
    assert not scope.allows_host("evil.example")

    bare = build_interactive_scan_config(_args(""))
    assert bare["allowed_hosts"] == []
    derived = build_host_scope(bare)
    assert derived is not None
    assert derived.allows_host("app.acme.test")

    unscoped = build_interactive_scan_config(_args(None))
    assert unscoped["allowed_hosts"] is None
    assert build_host_scope(unscoped) is None


def test_a_scope_is_refused_when_the_proxy_cannot_enforce_it() -> None:
    scope = HostScope.parse(["app.acme.test"])
    with pytest.raises(ValueError, match="proxy"):
        _require_enforceable_scope(scope, proxy=False)
    # With the proxy on, or with no scope at all, there is nothing to refuse.
    assert _require_enforceable_scope(scope, proxy=True) is None
    assert _require_enforceable_scope(None, proxy=False) is None


def test_the_sandbox_proxy_env_names_the_guard_not_caido() -> None:
    scope = HostScope.parse(["app.acme.test"])
    caido_port, exposed = _caido_ports(proxy=True, host_scope=scope)
    guard_url = _container_proxy_url()
    # A scoped run moves Caido to its private port and puts the guard in front.
    assert guard_url == "http://127.0.0.1:48080"
    assert caido_port == 48082
    assert 48080 in exposed
    assert caido_port in exposed

    # This is the environment the sandbox manifest hands every process, so these
    # are the values a shell's HTTP client actually picks up.
    env = _sandbox_environment(proxy=True)
    for var in ("http_proxy", "https_proxy", "ALL_PROXY"):
        assert env[var] == guard_url, f"{var} points at Caido instead of the guard"

    # An unscoped run is unchanged: one port, Caido's own, named by the env.
    plain_port, plain_exposed = _caido_ports(proxy=True, host_scope=None)
    assert plain_port == 48080
    assert plain_exposed == (48080,)
    assert _sandbox_environment(proxy=True)["http_proxy"] == "http://127.0.0.1:48080"


def test_a_scope_from_the_environment_is_recorded_and_survives_a_resume(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(scan_setup, "run_dir_for", lambda _name: tmp_path)
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, "app.acme.test,api.acme.test")

    def _fresh_args() -> argparse.Namespace:
        return argparse.Namespace(
            run_name="r1",
            targets_info=[],
            scan_mode="deep",
            instruction="",
            user_instruction=None,
            non_interactive=True,
            local_sources=[],
            workspace_files=[],
            workspace_mount=None,
            diff_scope={"active": False},
            scope_mode="auto",
            diff_base=None,
            allowed_hosts=None,
        )

    # A run scoped only by the environment records that scope.
    scan_setup._persist_run_record(_fresh_args())
    assert read_run_record(tmp_path)["allowed_hosts"] == ["app.acme.test", "api.acme.test"]

    # A later resume with no flag and no variable still enforces it: this is the
    # scope the record now carries, so nothing is dropped between invocations.
    monkeypatch.delenv(ALLOWED_HOSTS_ENV)
    restored = restore_allowed_hosts(read_run_record(tmp_path))
    assert restored == ["app.acme.test", "api.acme.test"]
    resumed_scope = build_host_scope(_scan("https://app.acme.test/", allowed_hosts=restored))
    assert resumed_scope is not None
    assert resumed_scope.allows_host("api.acme.test")
    assert not resumed_scope.allows_host("evil.example")


def test_a_resume_with_nothing_supplied_keeps_the_recorded_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(scan_setup, "run_dir_for", lambda _name: tmp_path)
    monkeypatch.delenv(ALLOWED_HOSTS_ENV, raising=False)
    write_run_record(tmp_path, {"run_id": "r1", "allowed_hosts": ["app.acme.test"]})
    scan_setup.prepare_run(argparse.Namespace(resume="r1", allowed_hosts=None))
    assert read_run_record(tmp_path)["allowed_hosts"] == ["app.acme.test"]


def test_a_scoped_run_does_not_exempt_loopback_from_the_guard() -> None:
    scope = HostScope.parse(["app.acme.test"])
    env = _sandbox_environment(proxy=True, host_scope=scope)

    # Every destination reaches the guard, loopback included: a request to
    # Caido's private port must not connect straight to its guest API.
    assert env["http_proxy"] == _container_proxy_url()
    assert env["NO_PROXY"] == ""
    assert "127.0.0.1" not in env["NO_PROXY"]
    assert "localhost" not in env["NO_PROXY"]

    # The browser's CDP connection keeps its own narrow exception instead.
    assert env["AGENT_BROWSER_PROXY_BYPASS"] == "localhost,127.0.0.1"

    # Unscoped runs are unchanged: Caido is the proxy, loopback stays out of it.
    plain = _sandbox_environment(proxy=True)
    assert plain["NO_PROXY"] == "localhost,127.0.0.1"
    assert "AGENT_BROWSER_PROXY_BYPASS" not in plain


def test_strix_probes_caido_without_going_through_the_proxy() -> None:
    # The guard's readiness probe runs before the guard listens, and the guest
    # login runs after it owns the port, so both have to skip the proxy env.
    assert "--noproxy '*'" in egress._START_SCRIPT

    class _Result:
        exit_code = 0
        stdout = b'{"data": {"loginAsGuest": {"token": {"accessToken": "tok"}}}}'
        stderr = b""

        def ok(self) -> bool:
            return True

    class _Session:
        def __init__(self) -> None:
            self.calls: list[tuple[str, ...]] = []

        async def exec(self, *args: str, **_kwargs: object) -> _Result:
            self.calls.append(args)
            return _Result()

    session = _Session()
    token = asyncio.run(
        caido_bootstrap._login_as_guest(session, container_url="http://127.0.0.1:48082")
    )
    assert token == "tok"  # noqa: S105 - a fixture value, not a credential
    curl = session.calls[0]
    assert "--noproxy" in curl
    assert curl[curl.index("--noproxy") + 1] == "*"
