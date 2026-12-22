from __future__ import annotations

import base64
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
