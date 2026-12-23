"""Open TCP ports of a target host, measured with nmap. No finding: an agent confirms.

A port that does not answer proves little: a firewall can drop the scan and still serve the
site. So a second small run asks for the target's own port and for the ports an earlier
scan found, and only a port that refuses the connection counts as closed.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import re
import socket
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field

from strix.core.checks.web import CheckResult, CheckSpec, clean


PORTS = CheckSpec("AO-PORTS", "WSTG-CONF-01", "open ports")
Execute = Callable[[list[str], int], Awaitable[tuple[str, int]]]

ALL_PORTS = 65535
THIS_COMPUTER = "this computer, only the given port is tested"
OPEN, CLOSED, FILTERED = "open", "closed", "filtered"
# Open as well, but the port of a website: nothing to follow up.
WEBSITE = "website"
SCANNED, ADDRESS = "scanned", "address"
_EVERY = "all"
# The program itself: the wrapper of Kali asks for raw sockets, which a hard scope takes away.
_NMAP = ("/usr/lib/nmap/nmap", "-sT", "-Pn", "-n", "--unprivileged", "-T4", "-v", "-oG", "-")
# Ports per second without a rate limit, and the most seconds a run may take, by its size.
_RATE = {100: 100, 1000: 100, ALL_PORTS: 500}
_SECONDS = {100: 600, 1000: 1200, ALL_PORTS: 3600}
_PARALLEL = {100: 20, 1000: 50, ALL_PORTS: 200}
_SERVICE_SECONDS = 180
# So many ports of the earlier scan are asked for again. The rest is not compared.
_MAX_AGAIN = 100
_MAX_SERVICES = 50
# More than this share of open ports is a device that accepts every connection.
_TOO_MANY = 0.3
_MAX_LISTED = 20
_USUAL = {80, 443}
_HOST = re.compile(r"(?=.*[a-z])[a-z0-9_]([a-z0-9._-]{0,251}[a-z0-9_])?", re.I)
_LIST = re.compile(r"^# Ports scanned: TCP\((\d+);([\d,-]*)\)", re.M)
_ANSWER = re.compile(r"^Host: \S+ \([^)\n]*\)\tPorts: ([^\t\n]*)(?:\tIgnored State: (\w+))?", re.M)
# nmap writes "|" for a "/" in the text of a service.
_PORT = re.compile(r"(\d+)/([a-z|]+)/tcp/[^/]*/([^/]*)/[^/]*/([^/]*)/")
# In the sandbox: the addresses of the host, then those of the computer it runs on.
_LOOKUP = """\
[ -z "$1" ] || getent ahosts "$1"
echo --
getent ahosts host.docker.internal
"""
_NAMES = ("localhost", "host.docker.internal", "gateway.docker.internal")


@dataclass
class Scan:
    """What one run of nmap saw. ``scanned`` is empty if it did not come to its end."""

    scanned: str = ""
    size: int = 0
    states: dict[int, str] = field(default_factory=dict[int, str])
    services: dict[int, str] = field(default_factory=dict[int, str])
    others: str = ""

    def state(self, port: int) -> str:
        state = self.states.get(port, self.others)
        return state if state in {OPEN, CLOSED} else FILTERED


def read_scan(output: str) -> Scan:
    listed, answer = _LIST.search(output), _ANSWER.search(output)
    if (
        listed is None
        or answer is None
        or not re.search(r"^# Nmap done .*\(1 host up\)", output, re.M)
    ):
        return Scan()
    scan = Scan(listed[2], int(listed[1]), others=answer[2] or "")
    for port, state, service, version in _PORT.findall(answer[1]):
        scan.states[int(port)] = state
        if state == OPEN:
            scan.services[int(port)] = clean(f"{service} {version}", 100)
    return scan


def is_this_computer(host: str) -> bool:
    """Whether ``host`` leads to the computer amberowl runs on. Asks the resolver."""
    host = host.rstrip(".")
    if host in _NAMES or host.endswith(".localhost"):
        return True
    try:
        found = {str(entry[4][0]) for entry in socket.getaddrinfo(host, None)}
    except (OSError, UnicodeError):
        return False
    return any(_is_own(address) for address in found)


def _is_own(address: str) -> bool:
    if ipaddress.ip_address(address.partition("%")[0]).is_loopback:
        return True
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        try:
            # Only an address of this computer can be bound.
            probe.bind((address, 0))
        except OSError:
            return False
    return True


async def _address(host: str, execute: Execute, known: str) -> tuple[str, str]:
    """The one address of ``host`` to scan, or "" and why there is none.

    Every run of nmap gets this address and never the name, which could lead each run to
    another server. ``known`` is the address of the earlier scan, taken again if it is
    still one of them. nmap would also read ``10.0.0.1-9`` as nine hosts.
    """
    try:
        found = {str(ipaddress.ip_address(host))}
        name = ""
    except ValueError:
        if not _HOST.fullmatch(host):
            return "", "no host name or address"
        found, name = set[str](), host
    output, _code = await execute(["sh", "-c", _LOOKUP, "lookup", name], 30)
    named, _, gateway = output.partition("--\n")
    found |= _addresses(named)
    if not found:
        return "", "the host name has no address"
    own = _addresses(gateway)
    for address in found:
        if address in own or await asyncio.to_thread(_is_own, address):
            return "", THIS_COMPUTER
    # IPv4 first, then always the same one.
    chosen = min(found, key=lambda address: (":" in address, address))
    return (known if known in found else chosen), ""


def _addresses(output: str) -> set[str]:
    """The addresses ``getent ahosts`` prints, one per line."""
    found: set[str] = set()
    for line in output.splitlines():
        with contextlib.suppress(ValueError, IndexError):
            found.add(str(ipaddress.ip_address(line.split()[0])))
    return found


def _wanted(mode: str, *, all_ports: bool) -> int:
    return 100 if mode == "quick" else ALL_PORTS if all_ports and mode == "deep" else 1000


def _size(wanted: int, rate: float | None) -> int:
    """How many ports to scan, 0 if even the smallest set takes too long at this rate."""
    for size in (ALL_PORTS, 1000, 100):
        # A silent port is asked twice.
        if size <= wanted and (rate is None or 2 * size / rate <= _SECONDS[size]):
            return size
    return 0


def _which(size: int) -> list[str]:
    return ["-p", "1-65535"] if size == ALL_PORTS else ["--top-ports", str(size)]


async def run(
    asset: str,
    host: str,
    own: Iterable[int],
    mode: str,
    *,
    execute: Execute,
    rate: float | None,
    all_ports: bool = False,
    earlier: CheckResult | None = None,
) -> CheckResult:
    """Scan ``host``. ``own`` are the ports of the target, ``rate`` is ports per second."""
    result = CheckResult(PORTS, asset)
    own = sorted(own)
    wanted = _wanted(mode, all_ports=all_ports)
    size = _size(wanted, rate)
    if not size:
        result.status, result.reason = "skipped", "the rate limit is too low"
        return result
    address, reason = await _address(
        host, execute, earlier.data.get(ADDRESS, "") if earlier else ""
    )
    if not address:
        result.status, result.reason = "skipped", reason
        return result
    target = ["-6", address] if ":" in address else [address]

    async def scan(which: list[str], retries: int, speed: float, seconds: int) -> Scan:
        options = ["--max-retries", str(retries), "--max-rate", f"{speed:g}", *which]
        command = ["timeout", "-k", "5", str(seconds), *_NMAP, *options, *target]
        output, _code = await execute(command, seconds + 15)
        return read_scan(output)

    found = await scan(
        [*_which(size), *([] if rate else ["--min-parallelism", str(_PARALLEL[size])])],
        1,
        min(rate or _RATE[size], _RATE[size]),
        _SECONDS[size],
    )
    if not found.scanned:
        result.status, result.reason = "failed", "nmap did not finish"
        return result
    before = open_ports(earlier)[:_MAX_AGAIN]
    asked = sorted({*own, *before})
    speed = min(rate or 100, 100)
    # Up to four attempts per port.
    seconds = 60 + int(4 * len(asked) / speed)
    again = await scan(["-p", ",".join(map(str, asked))], 3, speed, seconds)
    if not any(again.state(port) == OPEN for port in own):
        result.status = "failed"
        result.reason = "the port of the target itself did not answer the port scan"
        return result
    states = {port: found.state(port) for port in found.states} | {
        port: again.state(port) for port in asked
    }
    opened = sorted(port for port, state in states.items() if state == OPEN)
    result.observations["scanned"] = f"{_label(size)} on {address}"
    if all_ports and mode != "deep":
        result.observations["scanned"] += ", all ports need a deep scan"
    elif size < wanted:
        result.observations["scanned"] += ", fewer because of the rate limit"
    result.data[ADDRESS] = address
    if len(opened) > found.size * _TOO_MANY:
        result.status = "partial"
        result.reason = f"{len(opened)} of {found.size} ports accept a connection, like a firewall"
        return result
    result.data[SCANNED] = _EVERY if size == ALL_PORTS else _digest(found.scanned)
    expected = {*own, *_USUAL}
    others = [port for port in opened if port not in expected]
    result.data |= {f"{port}/tcp": states[port] for port in {*others, *before}}
    result.data |= {f"{port}/tcp": WEBSITE for port in {*opened} & expected}
    services = found.services
    if mode != "quick" and rate is None:
        # Asks more than --max-rate counts, so never with a rate limit.
        listed = ",".join(map(str, opened[:_MAX_SERVICES]))
        named = await scan(["-sV", "--version-light", "-p", listed], 1, 100, _SERVICE_SECONDS)
        services = services | named.services
    for port in opened:
        result.observations[f"{port}/tcp"] = services.get(port) or "open"
    if others:
        result.leads.append(_lead(others, services))
    return result


def _digest(scanned: str) -> str:
    return hashlib.sha256(scanned.encode()).hexdigest()[:16]


def _lead(others: list[int], services: Mapping[int, str]) -> str:
    names = [f"{port}/tcp {services.get(port, '')}".strip() for port in others[:_MAX_LISTED]]
    more = f" and {len(others) - _MAX_LISTED} more" if len(others) > _MAX_LISTED else ""
    return f"other open ports, should they be reachable: {', '.join(names)}{more}"


def _label(size: int) -> str:
    return "all TCP ports" if size == ALL_PORTS else f"the {size} most common TCP ports"


def open_ports(result: CheckResult | None) -> list[int]:
    """The open ports of ``result`` beside the website. It may come from a stored file."""
    data = result.data if result else {}
    ports = [
        int(name.removesuffix("/tcp"))
        for name, state in data.items()
        if state == OPEN and re.fullmatch(r"[1-9]\d{0,4}/tcp", name)
    ]
    return sorted(port for port in ports if port <= ALL_PORTS)


def covers(result: Mapping[str, str], other: Mapping[str, str]) -> bool:
    """Whether the scan with the data ``result`` asked for every port of ``other``."""
    scanned = result.get(SCANNED, "")
    return scanned == _EVERY or (scanned != "" and scanned == other.get(SCANNED))
