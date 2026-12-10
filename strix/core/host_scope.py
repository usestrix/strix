"""The hosts a scan may contact, and how a host is matched against them.

A scan is authorized against the targets it was given. Those targets are the
only hosts the agent has any business reaching, and until now that limit was
text in a prompt. This module is the one implementation of the limit itself:
:class:`HostScope` turns the authorized targets (or an explicit allowlist) into
a set of hosts and IP ranges, and answers whether a host a tool is about to
contact is inside it.

It is used in two places, and both call :meth:`HostScope.allows_host` so a host
cannot be judged one way in one place and another way in the other:

* the forward proxy Strix runs inside the sandbox, which sees every HTTP(S)
  request the agent's tooling makes (``strix/runtime/egress_guard.py``);
* the host-side replay path, whose requests leave through Caido from the host
  process and never touch the sandbox proxy (``strix/tools/proxy/tools.py``).

The module is standard-library only and is copied verbatim into the sandbox, so
it must not import anything from the rest of Strix.

Matching is deliberately strict about the spellings a host can be written in.
A hostname that resolves to an allowed address is not automatically allowed
(DNS answers change, and a name is what the agent asked for); the name has to
match. An address literal is compared as an address, after the alternative
spellings an attacker can use for one are folded together: ``127.0.0.1``,
``0177.0.0.1``, ``0x7f.0.0.1``, ``127.1`` and ``2130706433`` are one host.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlsplit


if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator


class HostScopeError(ValueError):
    """An allowlist entry that cannot be read as a host, address, or network."""


# A label is 1-63 characters; this is the loose ASCII shape we accept before
# IDNA-encoding it, so a value with a path or a scheme in it fails loudly
# instead of silently matching nothing.
_HOST_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")

# Only these schemes say which host a target is on. Anything else (file://,
# git+ssh://) carries no host to authorize.
_URL_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp"})


def _strip_port(authority: str) -> str:
    """Return the host part of ``host[:port]``, keeping IPv6 brackets intact."""
    if authority.startswith("["):
        end = authority.find("]")
        return authority if end == -1 else authority[: end + 1]
    if authority.count(":") == 1:
        return authority.split(":", 1)[0]
    # Two or more colons and no brackets is a bare IPv6 address, not a host:port.
    return authority


def _legacy_ipv4(value: str) -> ipaddress.IPv4Address | None:
    """Parse the non-canonical IPv4 spellings inet_aton accepts.

    ``inet_aton`` reads each part as decimal, octal (leading ``0``) or
    hexadecimal (leading ``0x``), and allows the last part to cover the
    remaining octets: ``127.1`` is ``127.0.0.1`` and ``2130706433`` is the same
    address again. A connection attempt is resolved by the same rules, so an
    allowlist that only compares dotted-quad strings is bypassed by spelling
    the address differently.
    """
    parts = value.split(".")
    if not parts or len(parts) > 4:
        return None
    numbers: list[int] = []
    for part in parts:
        if not part:
            return None
        lowered = part.lower()
        try:
            if lowered.startswith("0x"):
                number = int(lowered[2:], 16) if len(lowered) > 2 else 0
            elif len(lowered) > 1 and lowered.startswith("0"):
                number = int(lowered, 8)
            else:
                number = int(lowered, 10)
        except ValueError:
            return None
        numbers.append(number)
    # The final part may hold the remaining octets; the rest are single bytes.
    *leading, last = numbers
    if any(number > 255 for number in leading):
        return None
    limit = 256 ** (4 - len(leading))
    if last >= limit:
        return None
    combined = last
    for index, number in enumerate(leading):
        combined += number << (8 * (3 - index))
    return ipaddress.IPv4Address(combined)


def _as_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return the address ``value`` names, or None when it is not an address."""
    text = value.strip().strip("[]")
    if not text:
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        pass
    # ``ip_address`` rejects the legacy spellings that a socket still accepts.
    looks_numeric = "." in text or text.isdigit()
    if looks_numeric and re.fullmatch(r"[0-9a-fA-FxX.]+", text):
        return _legacy_ipv4(text)
    return None


def _normalize_hostname(value: str) -> str | None:
    """Lowercase, strip the root dot, and IDNA-encode a hostname."""
    text = value.strip().rstrip(".")
    if not text:
        return None
    try:
        # Non-ASCII names are compared in their wire form so that
        # ``bücher.example`` and ``xn--bcher-kva.example`` are one host.
        text = text.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    text = text.lower()
    labels = text.split(".")
    if not all(_HOST_LABEL_RE.match(label) for label in labels):
        return None
    return text


@dataclass(frozen=True)
class HostScope:
    """The hosts one scan may contact.

    ``hosts`` holds exact names, ``suffixes`` holds names whose subdomains are
    also in scope, and ``networks`` holds addresses and address ranges. An empty
    scope allows nothing: callers opt in to enforcement by holding a scope at
    all, so "no scope" is represented by ``None``, never by an empty scope.
    """

    hosts: frozenset[str] = field(default_factory=frozenset)
    suffixes: frozenset[str] = field(default_factory=frozenset)
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.hosts or self.suffixes or self.networks)

    @classmethod
    def parse(cls, entries: Iterable[str]) -> HostScope:
        """Build a scope from operator-supplied entries.

        Accepts bare hostnames, ``*.host`` wildcards, URLs, IP addresses and
        CIDR ranges. A bare hostname also covers its subdomains, because the
        target of a web scan is normally its apex plus whatever the site serves
        under it; ``host`` and ``*.host`` therefore mean the same thing.

        Raises :class:`HostScopeError` for an entry that is not a host, an
        address or a range, rather than ignoring it: a typo in an allowlist
        should stop the scan, not quietly narrow or widen it.
        """
        hosts: set[str] = set()
        suffixes: set[str] = set()
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in entries:
            for entry in str(raw).split(","):
                _add_entry(entry, hosts=hosts, suffixes=suffixes, networks=networks)
        return cls(
            hosts=frozenset(hosts),
            suffixes=frozenset(suffixes),
            networks=tuple(networks),
        )

    @classmethod
    def for_targets(cls, targets: Iterable[str]) -> HostScope:
        """Build the scope implied by the scan's own targets.

        Only the hosts a target names are authorized. A local directory or a
        repository path contributes nothing, and a repository URL contributes
        only its own host.
        """
        entries: list[str] = []
        for target in targets:
            host = host_from_target(target)
            if host is not None:
                entries.append(host)
        return cls.parse(entries)

    def allows_host(self, host: str) -> bool:
        """Whether ``host`` — a name, an address, or either with a port — is in scope."""
        authority = str(host).strip()
        if "@" in authority:
            # ``user:password@host``: the connection goes to what follows the
            # last ``@``, so that is the host that has to be in scope.
            authority = authority.rsplit("@", 1)[1]
        authority = _strip_port(authority)
        if not authority:
            return False
        address = _as_ip(authority)
        if address is not None:
            return self._allows_address(address)
        name = _normalize_hostname(authority)
        if name is None:
            return False
        return self._allows_name(name)

    def allows_url(self, url: str) -> bool:
        """Whether the host in ``url`` is in scope. A URL with no host is not."""
        try:
            parsed = urlsplit(str(url).strip())
            hostname = parsed.hostname
        except ValueError:
            return False
        if not hostname:
            return False
        return self.allows_host(hostname)

    def entries(self) -> list[str]:
        """The scope written back as allowlist entries, in the form :meth:`parse` reads."""
        return sorted(self.hosts | self.suffixes) + [str(network) for network in self.networks]

    def describe(self, *, limit: int = 6) -> str:
        """A short human-readable summary for a tool error or a log line."""
        names = sorted(self.suffixes) + sorted(self.hosts - self.suffixes)
        described = list(names[:limit]) + [str(network) for network in self.networks[:limit]]
        if not described:
            return "nothing (no host is allowed)"
        extra = len(names) + len(self.networks) - len(described)
        suffix = f" and {extra} more" if extra > 0 else ""
        return ", ".join(described) + suffix

    def _allows_address(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        # An IPv4-mapped IPv6 address (``::ffff:127.0.0.1``) names the same host
        # as its IPv4 form; judge it as the IPv4 address.
        mapped = getattr(address, "ipv4_mapped", None)
        if mapped is not None:
            address = mapped
        return any(address in network for network in self.networks)

    def _allows_name(self, name: str) -> bool:
        if name in self.hosts:
            return True
        return any(name == suffix or name.endswith("." + suffix) for suffix in self.suffixes)


def host_from_target(target: str) -> str | None:
    """The host a scan target names, or None when it names no host.

    A local path, a repository checkout and an API spec file all authorize no
    host. A URL target authorizes its own host, and a bare address or domain is
    returned as written.
    """
    text = str(target).strip()
    if not text:
        return None
    parsed = urlsplit(text)
    if parsed.scheme:
        # Only an http(s)/ws(s) URL names a host; ``git+ssh://`` and ``file://``
        # are not web targets.
        return parsed.hostname if parsed.scheme in _URL_SCHEMES else None
    if "/" in text or "\\" in text or "@" in text:
        # A path, or a ``user@host`` repository shorthand: neither names a host
        # to authorize.
        return None
    authority = _strip_port(text)
    if _as_ip(authority) is None and _normalize_hostname(authority) is None:
        return None
    return authority


def _add_entry(
    entry: str,
    *,
    hosts: set[str],
    suffixes: set[str],
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> None:
    text = entry.strip()
    if not text:
        return
    if text in {"*", "*.*"}:
        raise HostScopeError(
            "a bare wildcard allows every host; omit the allowlist to run without a host scope",
        )
    if "/" in text and "://" not in text:
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError as exc:
            raise HostScopeError(f"not an address range: {entry!r}") from exc
        return
    parsed = urlsplit(text)
    if parsed.scheme:
        if parsed.scheme not in _URL_SCHEMES:
            raise HostScopeError(f"not an http(s) URL: {entry!r}")
        if parsed.username is not None or parsed.password is not None:
            raise HostScopeError(f"a URL with credentials names no host to allow: {entry!r}")
        candidate = parsed.hostname or ""
    else:
        candidate = _strip_port(text)
    candidate = candidate.strip().lstrip("*").lstrip(".").rstrip(".")
    if not candidate:
        raise HostScopeError(f"not a host: {entry!r}")
    address = _as_ip(candidate)
    if address is not None:
        networks.append(ipaddress.ip_network(address))
        return
    name = _normalize_hostname(candidate)
    if name is None:
        raise HostScopeError(f"not a host: {entry!r}")
    hosts.add(name)
    suffixes.add(name)


def iter_allowed_names(scope: HostScope) -> Iterator[str]:
    """Every name in ``scope``, exact hosts first, for logging and tests."""
    yield from sorted(scope.hosts)
    yield from sorted(scope.suffixes - scope.hosts)
