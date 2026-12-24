"""Network-level enforcement of ``--hard-scope`` for the Docker sandbox.

The sandbox runs without NET_ADMIN and NET_RAW, so nothing in it (not even
root via sudo) can change firewall rules, open raw sockets or create
tunnels. A second, small "warden" container joins the sandbox's network
namespace with NET_ADMIN and loads an nftables table whose output policy is
drop. Allowed:

- loopback and replies to established connections;
- DNS to the resolvers Docker configured for the sandbox;
- the scope: IPs and networks named in the policy, IPs the in-scope host names
  resolve to at start, and IPs dnsmasq learns while it answers in-scope names
  (so rotating CDN addresses and wildcard subdomains keep working);
- passage hosts (SSO) on ports 80/443 at a browsing rate;
- the OAST server's domains on 80/443, so blind callbacks keep working.

A name that resolves to a private, carrier-grade NAT or link-local address
during the scan is refused unless that address was allowed explicitly or
resolved at start: a hostile in-scope domain cannot open the scanner's own
network or cloud metadata service. Everything else is rejected and counted;
the counts land in ``run.json``.

The sandbox's entrypoint waits for the warden before it starts the proxy, so every
process resolves names through the warden's dnsmasq from the start.
"""

from __future__ import annotations

import base64
import contextlib
import ipaddress
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, cast

from strix.core.scope_policy import ScopePolicy, oast_domains


if TYPE_CHECKING:
    from collections.abc import Iterable


logger = logging.getLogger(__name__)

WARDEN_COMMAND = "/usr/local/bin/strix-scope-warden"
SANDBOX_READY_MARKER = "/run/strix-scope/ready"
WARDEN_READY_MARKER = "/tmp/strix-warden-ready"  # noqa: S108  # nosec B108 - inside the warden container
DNS_LOG = "/tmp/strix-dns.log"  # noqa: S108  # nosec B108 - inside the warden container
WARDEN_LABEL = "strix.scope-warden-for"
_READY_TIMEOUT_SECONDS = 30.0


# Addresses a DNS answer must not open: private, carrier-grade NAT, link-local
# (cloud metadata), "this network", benchmarking, multicast and reserved
# ranges, and the IPv6 forms that map onto IPv4 (NAT64, 6to4, mapped).
PRIVATE_V4 = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
)
PRIVATE_V6 = (
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)

# A login flow needs a few dozen requests a second at most; this stops a
# passage host from being scanned through the network allowance.
PASSAGE_RATE = "limit rate 30/second burst 60 packets"


@dataclass
class WardenPlan:
    """Everything the warden needs, rendered from the policy."""

    resolvers: list[str]
    static: list[str] = field(default_factory=list[str])
    static_ports: list[tuple[str, int]] = field(default_factory=list[tuple[str, int]])
    passage_static: list[str] = field(default_factory=list[str])
    allow_domains: list[str] = field(default_factory=list[str])
    passage_domains: list[str] = field(default_factory=list[str])
    tool_domains: list[str] = field(default_factory=list[str])


def _split_family(addresses: Iterable[str]) -> tuple[list[str], list[str]]:
    """IPv4 and IPv6 networks, collapsed: nft refuses overlapping intervals
    (a host that resolves into an allowed network, two overlapping CIDRs)."""
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for address in addresses:
        network = ipaddress.ip_network(address, strict=False)
        if isinstance(network, ipaddress.IPv4Network):
            v4.append(network)
        else:
            v6.append(network)
    return (
        [str(net) for net in ipaddress.collapse_addresses(v4)],
        [str(net) for net in ipaddress.collapse_addresses(v6)],
    )


def _port_elements(static_ports: list[tuple[str, int]]) -> tuple[list[str], list[str]]:
    by_port: dict[int, list[str]] = {}
    for network, port in static_ports:
        by_port.setdefault(port, []).append(network)
    v4: list[str] = []
    v6: list[str] = []
    for port, networks in sorted(by_port.items()):
        nets4, nets6 = _split_family(networks)
        v4 += [f"{net} . {port}" for net in nets4]
        v6 += [f"{net} . {port}" for net in nets6]
    return v4, v6


def _elements(values: Iterable[str]) -> str:
    items = list(values)
    return f"elements = {{ {', '.join(items)} }}" if items else ""


def _set(name: str, kind: str, flags: str, values: Iterable[str] = ()) -> str:
    body = "; ".join(part for part in (f"type {kind}", f"flags {flags}", _elements(values)) if part)
    return f"  set {name} {{ {body}; }}"


def build_plan(
    policy: ScopePolicy,
    *,
    resolvers: list[str],
    resolved: dict[str, list[str]],
    environ: dict[str, str],
) -> WardenPlan:
    """The warden plan for ``policy``.

    ``resolved`` maps each exact host of the policy to the addresses it had in
    the sandbox at start (including /etc/hosts entries such as
    host.docker.internal).
    """
    plan = WardenPlan(resolvers=sorted(set(resolvers)), tool_domains=oast_domains(environ))
    for rule in policy.allow:
        if rule.network is not None:
            if rule.port is None:
                plan.static.append(str(rule.network))
            else:
                plan.static_ports.append((str(rule.network), rule.port))
        elif rule.host:
            plan.allow_domains.append(rule.host)
            if not rule.wildcard:
                plan.static.extend(resolved.get(rule.host, []))
    for rule in policy.passage:
        if rule.network is not None:
            plan.passage_static.append(str(rule.network))
        elif rule.host:
            plan.passage_domains.append(rule.host)
            if not rule.wildcard:
                # A name that points to the cloud's metadata address does not open it.
                plan.passage_static.extend(
                    address for address in resolved.get(rule.host, []) if not _is_metadata(address)
                )
    plan.allow_domains = sorted(set(plan.allow_domains))
    plan.passage_domains = sorted(set(plan.passage_domains))
    return plan


def _is_metadata(address: str) -> bool:
    """Where clouds hand out credentials: link-local, except at AWS over IPv6 and at Alibaba."""
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_link_local or str(ip) in {"fd00:ec2::254", "100.100.100.200"}


def render_nft(plan: WardenPlan) -> str:
    """The nftables ruleset the warden loads atomically with ``nft -f``."""
    static4, static6 = _split_family(plan.static)
    passage4, passage6 = _split_family(plan.passage_static)
    resolvers4, resolvers6 = _split_family(plan.resolvers)
    ports4, ports6 = _port_elements(plan.static_ports)
    lines = [
        "table inet strix",
        "delete table inet strix",
        "table inet strix {",
        _set("static4", "ipv4_addr", "interval", static4),
        _set("static6", "ipv6_addr", "interval", static6),
        _set("staticport4", "ipv4_addr . inet_service", "interval", ports4),
        _set("staticport6", "ipv6_addr . inet_service", "interval", ports6),
        _set("pstatic4", "ipv4_addr", "interval", passage4),
        _set("pstatic6", "ipv6_addr", "interval", passage6),
        _set("resolver4", "ipv4_addr", "interval", resolvers4),
        _set("resolver6", "ipv6_addr", "interval", resolvers6),
        _set("private4", "ipv4_addr", "interval", PRIVATE_V4),
        _set("private6", "ipv6_addr", "interval", PRIVATE_V6),
        # Filled by dnsmasq. No timeout: tools and browsers cache DNS answers
        # far longer than their TTL, and an expired entry would break them.
        "  set allow4 { type ipv4_addr; }",
        "  set allow6 { type ipv6_addr; }",
        "  set passage4 { type ipv4_addr; }",
        "  set passage6 { type ipv6_addr; }",
        "  set tool4 { type ipv4_addr; }",
        "  set tool6 { type ipv6_addr; }",
        "  set blocked4 { type ipv4_addr . inet_service; flags dynamic; size 65536; }",
        "  set blocked6 { type ipv6_addr . inet_service; flags dynamic; size 65536; }",
        "  chain output {",
        "    type filter hook output priority 0; policy drop;",
        "    oif lo accept",
        "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept",
        "    ct state established,related accept",
        "    ip daddr @static4 accept",
        "    ip6 daddr @static6 accept",
        "    ip daddr . tcp dport @staticport4 accept",
        "    ip daddr . udp dport @staticport4 accept",
        "    ip6 daddr . tcp dport @staticport6 accept",
        "    ip6 daddr . udp dport @staticport6 accept",
        "    ip daddr @resolver4 meta l4proto { tcp, udp } th dport 53 accept",
        "    ip6 daddr @resolver6 meta l4proto { tcp, udp } th dport 53 accept",
        # Before the private ranges: a company's sign-in host is often in one of them.
        f"    ip daddr @pstatic4 tcp dport {{ 80, 443 }} ct state new {PASSAGE_RATE} accept",
        f"    ip6 daddr @pstatic6 tcp dport {{ 80, 443 }} ct state new {PASSAGE_RATE} accept",
        "    ip daddr @private4 jump refuse",
        "    ip6 daddr @private6 jump refuse",
        "    ip daddr @allow4 accept",
        "    ip6 daddr @allow6 accept",
        f"    ip daddr @passage4 tcp dport {{ 80, 443 }} ct state new {PASSAGE_RATE} accept",
        f"    ip6 daddr @passage6 tcp dport {{ 80, 443 }} ct state new {PASSAGE_RATE} accept",
        "    ip daddr @tool4 tcp dport { 80, 443 } accept",
        "    ip6 daddr @tool6 tcp dport { 80, 443 } accept",
        "    jump refuse",
        "  }",
        "  chain refuse {",
        "    meta l4proto tcp add @blocked4 { ip daddr . tcp dport }",
        "    meta l4proto udp add @blocked4 { ip daddr . udp dport }",
        "    meta l4proto tcp add @blocked6 { ip6 daddr . tcp dport }",
        "    meta l4proto udp add @blocked6 { ip6 daddr . udp dport }",
        "    meta l4proto tcp reject with tcp reset",
        "    reject with icmpx admin-prohibited",
        "  }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def _nftset(domain: str, prefix: str) -> str:
    return f"nftset=/{domain}/4#inet#strix#{prefix}4,6#inet#strix#{prefix}6"


def render_dnsmasq(plan: WardenPlan) -> str:
    """dnsmasq config: answer on 127.0.0.1 and add in-scope answers to the sets.

    A dnsmasq ``/domain/`` entry also matches every subdomain, so an exact host
    rule opens its subdomains at the network level; the request tools still
    check the exact host.
    """
    lines = [
        "no-resolv",
        "no-hosts",
        "listen-address=127.0.0.1",
        "bind-interfaces",
        "user=nobody",
        "group=nogroup",
        "cache-size=2000",
        "log-queries",
        f"log-facility={DNS_LOG}",
    ]
    lines += [f"server={resolver}" for resolver in plan.resolvers]
    lines += [_nftset(domain, "allow") for domain in plan.allow_domains]
    lines += [_nftset(domain, "passage") for domain in plan.passage_domains]
    lines += [_nftset(domain, "tool") for domain in plan.tool_domains]
    return "\n".join(lines) + "\n"


_NAMESERVER = re.compile(r"^\s*nameserver\s+(\S+)", re.MULTILINE)


def parse_resolvers(resolv_conf: str) -> list[str]:
    """Nameserver addresses from a resolv.conf; loopback ones are skipped
    (dnsmasq takes 127.0.0.1) except Docker's embedded 127.0.0.11."""
    resolvers: list[str] = []
    for value in _NAMESERVER.findall(resolv_conf):
        address_text = value.split("%")[0]
        try:
            address = ipaddress.ip_address(address_text)
        except ValueError:
            continue
        if address.is_loopback and address_text != "127.0.0.11":
            continue
        resolvers.append(address_text)
    return resolvers


def parse_getent(output: str) -> list[str]:
    """Addresses from ``getent ahosts`` output."""
    addresses: list[str] = []
    for line in output.splitlines():
        fields = line.split()
        if fields:
            with contextlib.suppress(ValueError):
                addresses.append(str(ipaddress.ip_address(fields[0])))
    return sorted(set(addresses))


def exact_hosts(policy: ScopePolicy) -> list[str]:
    """Non-wildcard host names of the scope and passage, resolved once at start."""
    hosts = {
        rule.host for rule in (*policy.allow, *policy.passage) if rule.host and not rule.wildcard
    }
    return sorted(hosts)


def warden_environment(plan: WardenPlan) -> dict[str, str]:
    """The rendered nft rules and dnsmasq config, base64-encoded for the warden's env."""
    return {
        "STRIX_NFT_RULES": base64.b64encode(render_nft(plan).encode()).decode(),
        "STRIX_DNSMASQ_CONF": base64.b64encode(render_dnsmasq(plan).encode()).decode(),
    }


def _exec(container: Any, command: list[str], *, user: str = "root") -> tuple[int, str]:
    result = container.exec_run(command, user=user, demux=False)
    output = result.output.decode("utf-8", errors="replace") if result.output else ""
    return int(result.exit_code or 0), output


# Binaries with raw-socket file capabilities would refuse to start once the bounding set
# lacks them. The image has no nmap, but a user may add it.
_STRIP_NET_CAPS = (
    "getcap -r /usr/bin /usr/sbin /usr/lib/nmap /usr/local/bin 2>/dev/null "
    "| grep -E 'cap_net_(raw|admin)' | cut -d' ' -f1 "
    '| while read -r f; do setcap -r "$f"; done; '
    # sudo resets the environment; keep the connect scans of such an nmap for root too.
    "echo 'Defaults env_keep += \"NMAP_UNPRIVILEGED\"' > /etc/sudoers.d/strix-hard-scope; "
    "chmod 0440 /etc/sudoers.d/strix-hard-scope; true"
)


def prepare_sandbox(sandbox: Any, policy: ScopePolicy) -> tuple[list[str], dict[str, list[str]]]:
    """Resolvers and start-time addresses of the exact hosts, read in the
    sandbox; also strips raw-socket file capabilities, which the sandbox's reduced
    capability set could no longer grant (the program would not start at all)."""
    _, resolv = _exec(sandbox, ["cat", "/etc/resolv.conf"])
    resolved = {
        host: parse_getent(_exec(sandbox, ["getent", "ahosts", host])[1])
        for host in exact_hosts(policy)
    }
    _exec(sandbox, ["sh", "-c", _STRIP_NET_CAPS])
    return parse_resolvers(resolv), resolved


def _run_warden(docker_client: Any, sandbox: Any, plan: WardenPlan, image: str) -> Any:
    return docker_client.containers.run(
        image,
        entrypoint=[WARDEN_COMMAND],
        command=[],
        user="root",
        network_mode=f"container:{sandbox.id}",
        cap_add=["NET_ADMIN"],
        environment=warden_environment(plan),
        labels={WARDEN_LABEL: sandbox.id},
        detach=True,
        mem_limit="256m",
        # The warden's own /tmp. In one that everybody may write to, Linux (fs.protected_regular)
        # does not let root open the log that belongs to dnsmasq's user.
        tmpfs={"/tmp": "size=64m,mode=755"},  # noqa: S108  # nosec B108
    )


def start_warden(docker_client: Any, sandbox: Any, plan: WardenPlan, image: str) -> Any:
    """Start the warden in the sandbox's network namespace and wait until its
    rules are loaded; raise RuntimeError (fail closed) when it cannot."""
    try:
        warden = _run_warden(docker_client, sandbox, plan, image)
    except Exception as exc:
        raise RuntimeError(
            f"hard scope: cannot start the network warden from {image} ({exc}). "
            "--hard-scope needs the fork sandbox image 1.4.2-fork.2 or newer."
        ) from exc
    deadline = time.monotonic() + _READY_TIMEOUT_SECONDS
    _ACTIVE.append(warden)
    while time.monotonic() < deadline:
        warden.reload()
        if warden.status in {"exited", "dead"}:
            logs = warden.logs(tail=20).decode("utf-8", errors="replace")
            stop_warden(warden)
            raise RuntimeError(f"hard scope: the network warden failed to start: {logs.strip()}")
        if _exec(warden, ["test", "-f", WARDEN_READY_MARKER])[0] == 0:
            return warden
        time.sleep(0.2)
    stop_warden(warden)
    raise RuntimeError("hard scope: the network warden did not get ready in time")


def lock_sandbox(sandbox: Any) -> None:
    """Point the sandbox's resolver at the warden's dnsmasq and release its
    entrypoint, which waits for this before it starts the proxy."""
    script = (
        "set -e; grep -v '^nameserver' /etc/resolv.conf > /tmp/.strix-resolv || true; "
        "{ echo 'nameserver 127.0.0.1'; cat /tmp/.strix-resolv; } > /etc/resolv.conf; "
        "rm -f /tmp/.strix-resolv; "
        f"mkdir -p {SANDBOX_READY_MARKER.rsplit('/', 1)[0]}; touch {SANDBOX_READY_MARKER}"
    )
    code, output = _exec(sandbox, ["sh", "-c", script])
    if code != 0:
        raise RuntimeError(f"hard scope: could not lock the sandbox network: {output.strip()}")


def stop_warden(warden: Any) -> None:
    """Remove a warden container; never raises."""
    _ACTIVE[:] = [item for item in _ACTIVE if getattr(item, "id", None) != getattr(warden, "id", 0)]
    with contextlib.suppress(Exception):
        warden.remove(force=True)


def wardens_for(docker_client: Any, sandbox_id: str) -> list[Any]:
    """Warden containers labelled for this sandbox (also ones left by a crash)."""
    with contextlib.suppress(Exception):
        return list(
            docker_client.containers.list(
                all=True, filters={"label": f"{WARDEN_LABEL}={sandbox_id}"}
            )
        )
    return []


# One scan per process: the CLI runs one scan, and the hard-scope policy in
# scope_policy is process-wide as well.
_ACTIVE: list[Any] = []


def active_blocked() -> list[dict[str, Any]]:
    """Refused connections of every warden this process started."""
    blocked: list[dict[str, Any]] = []
    for warden in _ACTIVE:
        with contextlib.suppress(Exception):
            blocked.extend(blocked_connections(warden))
    return blocked


_REPLY = re.compile(r"reply (\S+) is (\S+)")


def _names_by_address(log: str) -> dict[str, set[str]]:
    """Map each answered address to the names asked for it, following CNAMEs
    back to the name a tool looked up (www.example.com, not its CDN alias)."""
    names: dict[str, set[str]] = {}
    aliases: dict[str, set[str]] = {}
    previous: str | None = None
    for name, answer in _REPLY.findall(log):
        # dnsmasq logs "reply a is <CNAME>", then the chain's next name.
        if previous is not None and name != previous:
            aliases.setdefault(name, set()).add(previous)
        if answer == "<CNAME>":
            previous = name
            continue
        previous = None
        names.setdefault(answer, set()).add(name)
    for found in names.values():
        pending = list(found)
        while pending:
            for origin in aliases.get(pending.pop(), set()) - found:
                found.add(origin)
                pending.append(origin)
    return names


def blocked_connections(warden: Any) -> list[dict[str, Any]]:
    """Refused destinations with the host names dnsmasq resolved them from."""
    _, log = _exec(warden, ["tail", "-n", "50000", DNS_LOG])
    names = _names_by_address(log)
    blocked: list[dict[str, Any]] = []
    for family in ("blocked4", "blocked6"):
        code, raw = _exec(warden, ["nft", "-j", "list", "set", "inet", "strix", family])
        if code != 0:
            continue
        with contextlib.suppress(ValueError, KeyError, TypeError):
            items: list[dict[str, Any]] = json.loads(raw)["nftables"]
            for item in items:
                elements = cast(
                    "list[dict[str, Any]]", dict(item.get("set") or {}).get("elem") or []
                )
                for element in elements:
                    address, port = cast("tuple[str, int]", element["concat"])
                    blocked.append(
                        {"ip": address, "port": port, "hosts": sorted(names.get(address, ()))}
                    )
    return sorted(blocked, key=lambda entry: (entry["hosts"] or [entry["ip"]], entry["port"]))
