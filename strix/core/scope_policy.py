"""Opt-in hard scope: which hosts a scan may send traffic to.

Without ``--hard-scope`` nothing here is active and scope stays advisory, as
in upstream Strix. With it, the policy holds the hosts of the scan targets plus
the ``--scope-allow`` patterns, and the request tools (``repeat_request``,
``diff_replay`` and everything built on the replay transport) refuse any other
host. Stored and found secrets are filled in only for in-scope and passage
hosts.

Passage hosts (``--scope-passage``) are identity providers and similar hosts
an in-scope app sends the browser to, such as an SSO login. They may be
visited to sign in, never tested: the request tools refuse them.

Patterns: ``host`` (that host only), ``*.example.com`` (subdomains only),
``host:8443`` (one port), ``10.0.0.0/24`` and ``2001:db8::/32`` (networks),
``[2001:db8::1]:443``. Loopback is always allowed: the sandbox's own proxy and
tools run there.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

from strix.core.secrets_vault import PLACEHOLDER_RE


if TYPE_CHECKING:
    from collections.abc import Mapping


logger = logging.getLogger(__name__)


_LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain"})
_URL_HOST = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://([^/\s'\"?#<>\\;&|()`$,}]+)")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def normalize_host(host: str) -> str:
    """Lower case, no trailing dot, IDNA (punycode) for non-ASCII names."""
    host = host.strip().strip("[]").rstrip(".").lower()
    if host and not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(f"not a valid host name: {host!r}") from exc
    return host


def _as_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_loopback(host: str) -> bool:
    ip = _as_ip(host)
    return host in _LOOPBACK_NAMES or (ip is not None and ip.is_loopback)


@dataclass(frozen=True)
class ScopeRule:
    """One allowed host, wildcard domain or network, optionally on one port."""

    text: str
    host: str | None = None
    wildcard: bool = False
    network: IPNetwork | None = None
    port: int | None = None

    def matches(self, host: str, port: int | None = None) -> bool:
        """Whether this rule covers the host (and port, when both name one)."""
        if self.port is not None and port is not None and port != self.port:
            return False
        if self.network is not None:
            ip = _as_ip(host)
            return ip is not None and ip.version == self.network.version and ip in self.network
        if self.wildcard:
            return host.endswith(f".{self.host}")
        return host == self.host


def _split_port(raw: str, text: str) -> tuple[str, int | None]:
    """``host`` and port from ``host``, ``host:port``, ``[v6]`` or ``[v6]:port``."""
    port: int | None = None
    if raw.startswith("["):
        host_part, _, rest = raw[1:].partition("]")
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                raise ValueError(f"bad port in {text!r}")
            port = int(rest[1:])
    elif raw.count(":") == 1:
        host_part, _, port_text = raw.partition(":")
        if not port_text.isdigit():
            raise ValueError(f"bad port in {text!r}")
        port = int(port_text)
    else:
        host_part = raw
    return host_part, port


def parse_rule(text: str) -> ScopeRule:
    """A rule from a ``--scope-allow``/``--scope-passage`` pattern.

    Raises ValueError for anything that is not a host, wildcard or network.
    """
    raw = text.strip()
    if not raw:
        raise ValueError("empty host pattern")
    if "://" in raw:
        raw = urlsplit(raw).netloc
    host_part, port = _split_port(raw, text)
    if port is not None and not 0 < port < 65536:
        raise ValueError(f"port out of range in {text!r}")
    if "/" in host_part:
        try:
            network = ipaddress.ip_network(host_part, strict=False)
        except ValueError as exc:
            raise ValueError(f"bad network {text!r}: {exc}") from exc
        return ScopeRule(text=text.strip(), network=network, port=port)
    wildcard = host_part.startswith("*.")
    host = normalize_host(host_part[2:] if wildcard else host_part)
    if not host or "*" in host or not re.fullmatch(r"[a-z0-9.:_-]+", host):
        raise ValueError(f"not a host pattern: {text!r}")
    if wildcard and _as_ip(host) is not None:
        raise ValueError(f"a wildcard needs a domain, not an IP: {text!r}")
    if _as_ip(host) is not None:
        return ScopeRule(text=text.strip(), network=ipaddress.ip_network(host), port=port)
    return ScopeRule(text=text.strip(), host=host, wildcard=wildcard, port=port)


def parse_rules(values: list[str] | None) -> list[ScopeRule]:
    """Rules from repeatable, comma-separated CLI values."""
    rules: list[ScopeRule] = []
    for value in values or []:
        rules.extend(parse_rule(part) for part in value.split(",") if part.strip())
    return rules


def host_and_port(url: str) -> tuple[str, int | None]:
    """The normalized host and explicit-or-default port of ``url``."""
    parts = urlsplit(url if "://" in url else f"https://{url}")
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = {"http": 80, "https": 443, "ws": 80, "wss": 443}.get(parts.scheme.lower())
    return normalize_host(parts.hostname or ""), port


def _target_rules(targets: Any) -> list[ScopeRule]:
    rules: list[ScopeRule] = []
    for raw in cast("list[object]", targets or []):
        if not isinstance(raw, dict):
            continue
        target = cast("dict[str, Any]", raw)
        details = cast("dict[str, Any]", target.get("details") or {})
        values: list[str] = []
        if target.get("type") == "web_application":
            values.append(str(details.get("target_url") or ""))
        elif target.get("type") == "ip_address":
            values.append(str(details.get("target_ip") or ""))
        elif target.get("type") == "api_spec":
            base_urls = cast("list[object]", details.get("base_urls") or [])
            values.extend(str(url) for url in base_urls)
        for value in values:
            try:
                host = host_and_port(value)[0] if "://" in value else value.strip()
                if host:
                    rules.append(parse_rule(host))
            except ValueError:
                # A templated spec server ("https://{tenant}.api.x.com") names no
                # host to allow; leaving it out keeps the scope closed.
                logger.warning("Hard scope: %r names no host; add it with --scope-allow", value)
    return rules


@dataclass(frozen=True)
class ScopePolicy:
    """The hard scope: hosts tools may attack, plus passage hosts for logins only."""

    allow: tuple[ScopeRule, ...]
    passage: tuple[ScopeRule, ...] = ()

    @classmethod
    def build(
        cls, targets: Any, allow: list[str] | None = None, passage: list[str] | None = None
    ) -> ScopePolicy:
        """Build the policy from the targets plus --scope-allow and --scope-passage rules."""
        return cls(
            allow=tuple(_target_rules(targets) + parse_rules(allow)),
            passage=tuple(parse_rules(passage)),
        )

    def allows(self, host: str, port: int | None = None) -> bool:
        """True for loopback and for hosts the scan may test."""
        host = normalize_host(host)
        return _is_loopback(host) or any(rule.matches(host, port) for rule in self.allow)

    def is_passage(self, host: str, port: int | None = None) -> bool:
        """Whether the host is a passage host (reachable, never attacked)."""
        host = normalize_host(host)
        return any(rule.matches(host, port) for rule in self.passage)

    def refusal(self, url: str, *, passage_ok: bool) -> str | None:
        """Why traffic to ``url`` is refused, or None when it may go out."""
        return self.host_refusal(*host_and_port(url), passage_ok=passage_ok)

    def host_refusal(self, host: str, port: int | None, *, passage_ok: bool) -> str | None:
        """Why traffic to ``host``/``port`` is refused, or None."""
        host = normalize_host(host)
        if not host or self.allows(host, port):
            return None
        if self.is_passage(host, port):
            if passage_ok:
                return None
            return (
                f"{host} is a passage host (sign-in only): visit it in the browser to log in, "
                "never send test requests to it."
            )
        return (
            f"{host} is outside the hard scope set for this scan. Only the user can widen it "
            "(--scope-allow); report the host if you need it."
        )

    def to_config(self) -> dict[str, Any]:
        """The policy as the JSON-safe dict stored in scan config and run.json."""
        return {
            "hard": True,
            "allow": [rule.text for rule in self.allow],
            "passage": [rule.text for rule in self.passage],
        }

    @classmethod
    def from_config(cls, config: Any) -> ScopePolicy | None:
        """Rebuild the policy from to_config() output; None when no hard scope is set."""
        if not isinstance(config, dict):
            return None
        stored = cast("dict[str, Any]", config)
        if not stored.get("hard"):
            return None
        return cls(
            allow=tuple(parse_rules(stored.get("allow"))),
            passage=tuple(parse_rules(stored.get("passage"))),
        )


def hard_scope_config(args: Any) -> dict[str, Any] | None:
    """The scan config entry for ``--hard-scope``, or None when it is off."""
    if not getattr(args, "hard_scope", False):
        return None
    return ScopePolicy.build(
        getattr(args, "targets_info", None),
        getattr(args, "scope_allow", None),
        getattr(args, "scope_passage", None),
    ).to_config()


_POLICY: ScopePolicy | None = None


def set_scan_scope(policy: ScopePolicy | None) -> None:
    """Set the process-wide hard scope (one scan per process); None turns it off."""
    global _POLICY  # noqa: PLW0603 - one policy per scan process, like the rate limit
    _POLICY = policy  # pyright: ignore[reportConstantRedefinition]


def scan_scope() -> ScopePolicy | None:
    """The hard-scope policy of the running scan, or None (advisory scope)."""
    return _POLICY


def request_refusal(url: str) -> str | None:
    """Why a test request to ``url`` is refused under hard scope, or None."""
    policy = _POLICY
    return None if policy is None else policy.refusal(url, passage_ok=False)


def connection_refusal(host: str, port: int | None) -> str | None:
    """Why a test request to the proxy connection ``host``/``port`` is refused."""
    policy = _POLICY
    return None if policy is None else policy.host_refusal(host, port, passage_ok=False)


# Default servers of interactsh-client. With hard scope they are the only hosts
# outside the scope that the network lets through.
PUBLIC_OAST_DOMAINS = ("oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me")
_OAST_HELPER_CALL = re.compile(r"\boast\.py\s+url\b")


def oast_domains(environ: Mapping[str, str]) -> list[str]:
    """Domains the OAST client talks to: the self-hosted server, or the public pool."""
    server = environ.get("STRIX_OAST_SERVER", "").strip()
    if not server:
        return list(PUBLIC_OAST_DOMAINS)
    host = server.split("://")[-1].split("/")[0].rsplit(":", 1)[0]
    return [normalize_host(host)] if host else []


def _names_oast_host(policy: ScopePolicy, text: str) -> bool:
    """Whether ``text`` names a callback host outside the scope, with or without a scheme."""
    if _OAST_HELPER_CALL.search(text):
        return True
    return any(
        re.search(rf"(?<![A-Za-z0-9-]){re.escape(domain)}(?![A-Za-z0-9.-]*[A-Za-z0-9])", text, re.I)
        for domain in oast_domains(os.environ)
        if not policy.allows(domain)
    )


def secret_refusal(text: str) -> str | None:
    """Why stored secrets may not be filled into ``text`` (a command or request
    that names hosts), or None. Passage hosts may receive them: signing in to
    an SSO is what they are for."""
    policy = _POLICY
    if policy is None or not PLACEHOLDER_RE.search(text):
        return None
    if _names_oast_host(policy, text):
        return (
            "secrets are not filled in: the command names an out-of-band callback host. To send "
            "a callback payload to an in-scope host with this secret, use repeat_request."
        )
    for match in _URL_HOST.finditer(text):
        reason = policy.refusal(match.group(0), passage_ok=True)
        if reason:
            return f"secrets are not filled in: {reason}"
    return None
