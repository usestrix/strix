from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from strix.core import scope_policy
from strix.core.scope_policy import ScopePolicy
from strix.runtime import docker_client, scope_warden


if TYPE_CHECKING:
    from collections.abc import Iterator


_TARGETS = [{"type": "web_application", "details": {"target_url": "https://shop.example.com"}}]


@pytest.fixture
def policy() -> Iterator[ScopePolicy]:
    scope = ScopePolicy.build(
        _TARGETS, ["*.api.example.com", "10.0.0.0/24:8443", "2001:db8::/32"], ["sso.idp.test"]
    )
    scope_policy.set_scan_scope(scope)
    yield scope
    scope_policy.set_scan_scope(None)


def _plan(policy: ScopePolicy, **environ: str) -> scope_warden.WardenPlan:
    return scope_warden.build_plan(
        policy,
        resolvers=["192.168.65.7"],
        resolved={"shop.example.com": ["203.0.113.10"], "sso.idp.test": ["198.51.100.5"]},
        environ=environ,
    )


def test_plan_splits_static_addresses_domains_and_passage(policy: ScopePolicy) -> None:
    plan = _plan(policy)

    assert "203.0.113.10" in plan.static
    assert "2001:db8::/32" in plan.static
    assert plan.static_ports == [("10.0.0.0/24", 8443)]
    assert plan.allow_domains == ["api.example.com", "shop.example.com"]
    assert plan.passage_domains == ["sso.idp.test"]
    assert plan.passage_static == ["198.51.100.5"]
    assert plan.tool_domains == list(scope_policy.PUBLIC_OAST_DOMAINS)


def test_a_sign_in_host_does_not_open_the_metadata_address(policy: ScopePolicy) -> None:
    for address in (
        "169.254.169.254",
        "fe80::1",
        "::ffff:169.254.169.254",
        "fd00:ec2::254",
        "100.100.100.200",
    ):
        plan = scope_warden.build_plan(
            policy, resolvers=[], resolved={"sso.idp.test": [address, "10.1.2.3"]}, environ={}
        )
        assert plan.passage_static == ["10.1.2.3"]


def test_a_self_hosted_oast_server_replaces_the_public_pool(policy: ScopePolicy) -> None:
    plan = _plan(policy, STRIX_OAST_SERVER="https://oast.corp.example:8443/")

    assert plan.tool_domains == ["oast.corp.example"]


def test_nft_rules_drop_by_default_and_refuse_private_answers_first(policy: ScopePolicy) -> None:
    rules = scope_warden.render_nft(_plan(policy))

    assert "type filter hook output priority 0; policy drop;" in rules
    assert "203.0.113.10/32" in rules
    assert "10.0.0.0/24 . 8443" in rules
    assert "169.254.0.0/16" in rules
    # Private answers are refused before the DNS-learned allow sets.
    assert rules.index("ip daddr @private4 jump refuse") < rules.index("ip daddr @allow4 accept")
    # Static scope comes before the private refusal, so explicit internal targets work.
    assert rules.index("ip daddr @static4 accept") < rules.index("ip daddr @private4 jump refuse")
    # A sign-in host named by the user may be in the company's own network.
    assert rules.index("ip daddr @pstatic4 tcp") < rules.index("ip daddr @private4 jump refuse")
    assert rules.index("ip6 daddr @pstatic6 tcp") < rules.index("ip6 daddr @private6 jump refuse")
    assert rules.index("ip daddr @private4 jump refuse") < rules.index("ip daddr @passage4 tcp")
    assert "ct state new limit rate 30/second" in rules
    assert rules.rstrip().endswith("}")


def test_dnsmasq_fills_the_sets_for_scope_passage_and_oast(policy: ScopePolicy) -> None:
    config = scope_warden.render_dnsmasq(_plan(policy))

    assert "server=192.168.65.7" in config
    assert "nftset=/api.example.com/4#inet#strix#allow4,6#inet#strix#allow6" in config
    assert "nftset=/sso.idp.test/4#inet#strix#passage4,6#inet#strix#passage6" in config
    assert "nftset=/oast.fun/4#inet#strix#tool4,6#inet#strix#tool6" in config
    assert "listen-address=127.0.0.1" in config
    assert "no-resolv" in config


def test_warden_environment_round_trips(policy: ScopePolicy) -> None:
    env = scope_warden.warden_environment(_plan(policy))

    assert "table inet strix" in base64.b64decode(env["STRIX_NFT_RULES"]).decode()
    assert "nftset=" in base64.b64decode(env["STRIX_DNSMASQ_CONF"]).decode()


def test_resolv_conf_and_getent_parsing() -> None:
    resolv = "search lan\nnameserver 127.0.0.1\nnameserver 127.0.0.11\nnameserver fe80::1%eth0\n"
    assert scope_warden.parse_resolvers(resolv) == ["127.0.0.11", "fe80::1"]

    getent = "203.0.113.10   STREAM shop.example.com\n203.0.113.10 DGRAM\n2001:db8::5 STREAM\n"
    assert scope_warden.parse_getent(getent) == ["2001:db8::5", "203.0.113.10"]


def test_blocked_hosts_are_named_by_the_name_a_tool_asked_for() -> None:
    log = (
        "query[A] www.iana.org from 127.0.0.1\n"
        "reply www.iana.org is <CNAME>\n"
        "reply www.iana.org.cdn.cloudflare.net is 104.18.24.232\n"
        "reply github.com is 140.82.121.4\n"
    )

    names = scope_warden._names_by_address(log)

    assert names["104.18.24.232"] == {"www.iana.org", "www.iana.org.cdn.cloudflare.net"}
    assert names["140.82.121.4"] == {"github.com"}


@pytest.mark.usefixtures("policy")
def test_hard_scope_sandbox_loses_network_caps_and_waits_for_the_warden() -> None:
    kwargs: dict[str, Any] = {"cap_add": ["NET_ADMIN", "NET_RAW"], "environment": {"A": "1"}}

    docker_client._apply_hard_scope(kwargs)

    assert kwargs["cap_add"] == []
    assert kwargs["cap_drop"] == ["NET_ADMIN", "NET_RAW"]
    assert kwargs["environment"] == {"A": "1", "STRIX_HARD_SCOPE": "1", "NMAP_UNPRIVILEGED": "1"}
    assert kwargs["tmpfs"] == {"/run/strix-scope": "size=1m"}


@pytest.mark.usefixtures("policy")
@pytest.mark.parametrize(
    "kwargs",
    [{"cap_add": ["SYS_ADMIN"]}, {"devices": ["/dev/net/tun:/dev/net/tun:rwm"]}],
)
def test_hard_scope_refuses_ways_around_the_warden(kwargs: dict[str, Any]) -> None:
    with pytest.raises(RuntimeError, match="--hard-scope"):
        docker_client._apply_hard_scope(kwargs)


def test_without_hard_scope_the_sandbox_is_unchanged() -> None:
    scope_policy.set_scan_scope(None)
    kwargs: dict[str, Any] = {"cap_add": ["NET_ADMIN", "NET_RAW"], "environment": None}

    docker_client._apply_hard_scope(kwargs)

    assert kwargs == {"cap_add": ["NET_ADMIN", "NET_RAW"], "environment": None}


@pytest.mark.usefixtures("policy")
def test_a_warden_that_cannot_start_points_at_the_image() -> None:
    class _Containers:
        def run(self, *_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("exec: strix-scope-warden: not found")

    client = SimpleNamespace(containers=_Containers())
    sandbox = SimpleNamespace(id="abc")
    plan = scope_warden.WardenPlan(resolvers=["192.168.65.7"])

    with pytest.raises(RuntimeError, match=r"1\.4\.2-fork\.2"):
        scope_warden.start_warden(client, sandbox, plan, "old-image")


@pytest.mark.usefixtures("policy")
async def test_sandbox_is_discarded_when_the_warden_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    deleted: list[Any] = []
    state = SimpleNamespace(container_id="c1", image="i")
    session = SimpleNamespace(_inner=SimpleNamespace(state=state))

    async def fake_super_create(_self: Any, **_kwargs: Any) -> Any:
        return session

    async def fake_delete(_self: Any, sess: Any) -> Any:
        deleted.append(sess)
        return sess

    def failing_warden(*_args: Any) -> None:
        raise RuntimeError("hard scope: the network warden failed to start")

    monkeypatch.setattr(docker_client.DockerSandboxClient, "create", fake_super_create)
    monkeypatch.setattr(docker_client.StrixDockerSandboxClient, "delete", fake_delete)
    monkeypatch.setattr(docker_client, "_start_scope_warden", failing_warden)
    client = docker_client.StrixDockerSandboxClient.__new__(docker_client.StrixDockerSandboxClient)
    client.docker_client = None

    with pytest.raises(RuntimeError, match="warden failed"):
        await client.create()

    assert deleted == [session]


def test_overlapping_networks_are_collapsed_for_nft() -> None:
    plan = scope_warden.WardenPlan(
        resolvers=[],
        static=["10.0.0.0/24", "10.0.0.5", "10.0.0.0/16", "2001:db8::1", "2001:db8::/32"],
        static_ports=[("10.1.0.0/24", 8443), ("10.1.0.7", 8443), ("10.1.0.7", 22)],
    )

    rules = scope_warden.render_nft(plan)

    assert "elements = { 10.0.0.0/16 }" in rules
    assert "elements = { 2001:db8::/32 }" in rules
    assert "10.1.0.7/32 . 22, 10.1.0.0/24 . 8443" in rules


# --- the warden container ------------------------------------------------------


class _Container:
    """Answers ``exec_run`` by the first word of the command, and notes every command."""

    def __init__(self, answers: dict[str, tuple[int, str]], status: str = "running") -> None:
        self.id = "c1"
        self.status = status
        self.removed = False
        self.ran: list[list[str]] = []
        self._answers = answers

    def exec_run(self, command: list[str], **_: Any) -> Any:
        self.ran.append(command)
        code, output = self._answers.get(command[0], (0, ""))
        return SimpleNamespace(exit_code=code, output=output.encode())

    def reload(self) -> None:
        pass

    def logs(self, **_: Any) -> bytes:
        return b"nft: syntax error"

    def remove(self, *, force: bool) -> None:
        assert force
        self.removed = True


class _Docker:
    def __init__(self, warden: _Container) -> None:
        self.started: dict[str, Any] = {}
        self._warden = warden
        self.containers = SimpleNamespace(run=self._run)

    def _run(self, image: str, **kwargs: Any) -> _Container:
        self.started = {"image": image, **kwargs}
        return self._warden


@pytest.fixture(autouse=True)
def _no_active_warden(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scope_warden, "_ACTIVE", [])


def test_the_warden_only_joins_the_network_of_its_sandbox(policy: ScopePolicy) -> None:
    warden = _Container({"test": (0, "")})
    engine = _Docker(warden)

    assert scope_warden.start_warden(engine, _Container({}), _plan(policy), "image") is warden

    assert engine.started["network_mode"] == "container:c1"
    assert engine.started["cap_add"] == ["NET_ADMIN"]
    more = {"privileged", "pid_mode", "mounts", "volumes", "devices", "security_opt", "ports"}
    assert not more & engine.started.keys()
    assert not warden.removed


def test_a_warden_that_ends_stops_the_scan_with_its_reason(policy: ScopePolicy) -> None:
    warden = _Container({}, status="exited")
    with pytest.raises(RuntimeError, match="nft: syntax error"):
        scope_warden.start_warden(_Docker(warden), _Container({}), _plan(policy), "image")
    assert warden.removed
    assert scope_warden._ACTIVE == []


def test_a_warden_that_never_gets_ready_stops_the_scan(
    policy: ScopePolicy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(scope_warden, "_READY_TIMEOUT_SECONDS", 0.3)
    warden = _Container({"test": (1, "")})
    with pytest.raises(RuntimeError, match="did not get ready"):
        scope_warden.start_warden(_Docker(warden), _Container({}), _plan(policy), "image")
    assert warden.removed


def test_a_sandbox_that_cannot_be_locked_stops_the_scan() -> None:
    with pytest.raises(RuntimeError, match="read-only file system"):
        scope_warden.lock_sandbox(_Container({"sh": (1, "read-only file system")}))


def test_the_sandbox_is_released_only_after_the_warden_is_ready(policy: ScopePolicy) -> None:
    order: list[str] = []
    warden = _Container({"test": (0, "")})
    sandbox = _Container(
        {
            "cat": (0, "nameserver 192.168.65.7\n"),
            "getent": (0, "203.0.113.10 STREAM shop.example.com\n"),
        }
    )
    engine = _Docker(warden)
    run, execute, ran = engine._run, sandbox.exec_run, sandbox.ran

    def started(image: str, **kwargs: Any) -> _Container:
        order.append("warden")
        return run(image, **kwargs)

    def noted(command: list[str], **kwargs: Any) -> Any:
        if scope_warden.SANDBOX_READY_MARKER in command[-1]:
            order.append("released")
        return execute(command, **kwargs)

    sandbox.exec_run = noted  # type: ignore[method-assign]
    engine.containers = SimpleNamespace(run=started, get=lambda _id: sandbox)

    docker_client._start_scope_warden(engine, "c1", "image")

    assert order == ["warden", "released"]
    # Names are asked at the warden, or its rules never learn the addresses.
    (released,) = [c[-1] for c in ran if scope_warden.SANDBOX_READY_MARKER in c[-1]]
    assert "nameserver 127.0.0.1" in released
    rules = base64.b64decode(engine.started["environment"]["STRIX_NFT_RULES"]).decode()
    assert "203.0.113.10/32" in rules
    # Only exact names are looked up: a wildcard has no address of its own.
    assert [c[2] for c in sandbox.ran if c[0] == "getent"] == scope_warden.exact_hosts(policy)


def test_refused_connections_are_listed_with_the_name_that_was_asked_for() -> None:
    elements = [{"concat": ["198.51.100.9", 443]}, {"concat": ["203.0.113.99", 22]}]
    answer = {"nftables": [{"metainfo": {}}, {"set": {"elem": elements}}]}
    warden = _Container({"tail": (0, "reply evil.example is 198.51.100.9\n")})
    execute = warden.exec_run

    def listed(command: list[str], **kwargs: Any) -> Any:
        if command[-1] == "blocked4":
            return SimpleNamespace(exit_code=0, output=json.dumps(answer).encode())
        if command[-1] == "blocked6":
            return SimpleNamespace(exit_code=1, output=b"no such set")
        return execute(command, **kwargs)

    warden.exec_run = listed  # type: ignore[method-assign]
    gone = _Container({})
    gone.exec_run = None  # type: ignore[assignment, method-assign]
    scope_warden._ACTIVE.extend([gone, warden])

    # A warden that is gone must not hide what the other one refused.
    assert scope_warden.active_blocked() == [
        {"ip": "203.0.113.99", "port": 22, "hosts": []},
        {"ip": "198.51.100.9", "port": 443, "hosts": ["evil.example"]},
    ]
