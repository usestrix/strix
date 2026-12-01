"""Host-level scope guard for 1Password credentials.

An item's secrets may be used ONLY on hosts that match BOTH:
1. At least one URL configured on the 1Password item, AND
2. The active scan's authorized target scope.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlsplit


if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence


_PLACEHOLDER_RE = re.compile(r"\{\{op://[^{}\r\n]+?\}\}")
_URL_IN_TEXT_RE = re.compile(
    r"(?:https?|wss?|ftps?)://[^\s'\"<>`\\|;)\]]+",
    re.IGNORECASE,
)
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ftps": 990}


class ScopeViolationError(PermissionError):
    """Raised when a credential use targets a host outside item URLs or scan scope."""


@dataclass(frozen=True)
class HostSpec:
    """Normalized host + optional explicit port + wildcard flag."""

    host: str
    port: int | None = None
    wildcard: bool = False

    def display(self) -> str:
        prefix = "*." if self.wildcard else ""
        if self.port is not None:
            return f"{prefix}{self.host}:{self.port}"
        return f"{prefix}{self.host}"


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if _is_ip(host) or host == "localhost":
        return True
    labels = host.split(".")
    if len(labels) < 2:
        return False
    return all(_DOMAIN_LABEL_RE.match(label) for label in labels)


def parse_host_spec(raw: str) -> HostSpec | None:
    """Parse a URL, ``host:port``, wildcard domain, or IP into a :class:`HostSpec`."""
    text = raw.strip().rstrip(",.;")
    if not text or text.startswith(("/", "./", "../", "~")):
        return None

    wildcard = False
    candidate = text
    if "://" in candidate:
        scheme, rest = candidate.split("://", 1)
        if rest.startswith("*."):
            wildcard = True
            candidate = f"{scheme}://{rest[2:]}"
    elif candidate.startswith("*."):
        wildcard = True
        candidate = f"//{candidate[2:]}"
    else:
        candidate = f"//{candidate}"

    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError:
        return None

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not _is_valid_hostname(hostname) or (wildcard and _is_ip(hostname)):
        return None

    scheme_lower = (parsed.scheme or "").lower()
    if port is not None and scheme_lower in _DEFAULT_PORTS and port == _DEFAULT_PORTS[scheme_lower]:
        port = None

    return HostSpec(host=hostname, port=port, wildcard=wildcard)


def _ports_compatible(target_port: int | None, allowed_port: int | None) -> bool:
    return allowed_port is None or target_port is None or allowed_port == target_port


def _matches_item_spec(target: HostSpec, item_spec: HostSpec) -> bool:
    """Strict host matching against a 1Password item's configured URL."""
    if item_spec.wildcard:
        host_ok = target.host == item_spec.host or target.host.endswith(f".{item_spec.host}")
    else:
        host_ok = target.host == item_spec.host
    return host_ok and _ports_compatible(target.port, item_spec.port)


def _matches_scope_spec(target: HostSpec, scope_spec: HostSpec) -> bool:
    """Host matching against a scan's authorized target scope."""
    if target.host == scope_spec.host:
        host_ok = True
    elif _is_ip(scope_spec.host) or scope_spec.host == "localhost":
        host_ok = False
    else:
        # Wildcard (`*.example.com`) and domain targets (`example.com`) cover subdomains,
        # never sibling domains (`prod.example.com` != `staging.example.com`).
        host_ok = target.host.endswith(f".{scope_spec.host}")
    return host_ok and _ports_compatible(target.port, scope_spec.port)


def extract_scope_hosts(scan_targets: Iterable[str] | None) -> list[HostSpec]:
    """Extract all network host specs from ``context['scan_targets']``."""
    specs: list[HostSpec] = []
    seen: set[HostSpec] = set()
    for target in scan_targets or ():
        spec = parse_host_spec(target)
        if spec is not None and spec not in seen:
            seen.add(spec)
            specs.append(spec)
    return specs


def extract_item_hosts(item_urls: Iterable[str] | None) -> list[HostSpec]:
    """Extract all valid host specs from a 1Password item's URL list."""
    specs: list[HostSpec] = []
    seen: set[HostSpec] = set()
    for url in item_urls or ():
        spec = parse_host_spec(url)
        if spec is not None and spec not in seen:
            seen.add(spec)
            specs.append(spec)
    return specs


def extract_command_hosts(cmd: str) -> list[HostSpec]:
    """Extract every URL host referenced in a shell command (ignoring ``{{op://...}}``)."""
    stripped = _PLACEHOLDER_RE.sub("", cmd)
    specs: list[HostSpec] = []
    seen: set[HostSpec] = set()
    for match in _URL_IN_TEXT_RE.finditer(stripped):
        spec = parse_host_spec(match.group(0))
        if spec is not None and spec not in seen:
            seen.add(spec)
            specs.append(spec)
    return specs


def check_credential_scope(
    *,
    target_hosts: Sequence[HostSpec],
    item_title: str,
    item_urls: Sequence[str],
    scan_targets: Sequence[str],
) -> None:
    """Verify every host in ``target_hosts`` matches BOTH ``item_urls`` and ``scan_targets``.

    Raises :class:`ScopeViolationError` with a clear reason if any check fails.
    """
    if not target_hosts:
        raise ScopeViolationError(
            f"Refusing to use credentials for '{item_title}': could not determine a target "
            "URL/host. Open an in-scope page in the browser or include the target URL "
            "(e.g. https://...) in the command."
        )

    item_specs = extract_item_hosts(item_urls)
    if not item_specs:
        raise ScopeViolationError(
            f"Refusing to use credentials for '{item_title}': the 1Password item has no "
            "URLs configured, so host binding cannot be verified."
        )

    scope_specs = extract_scope_hosts(scan_targets)
    if not scope_specs:
        raise ScopeViolationError(
            f"Refusing to use credentials for '{item_title}': the scan has no authorized "
            "network target scope."
        )

    for target in target_hosts:
        if not any(_matches_scope_spec(target, scope_spec) for scope_spec in scope_specs):
            allowed = ", ".join(s.display() for s in scope_specs)
            raise ScopeViolationError(
                f"Refusing to use credentials for '{item_title}' on '{target.display()}': "
                f"host is outside the scan's authorized target scope ({allowed})."
            )
        if not any(_matches_item_spec(target, item_spec) for item_spec in item_specs):
            allowed = ", ".join(s.display() for s in item_specs)
            raise ScopeViolationError(
                f"Refusing to use credentials for '{item_title}' on '{target.display()}': "
                f"host does not match any URL configured on this 1Password item ({allowed})."
            )
