# ADR-0043: The port scan is amberowl's own

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

## Context

ADR-0035 chose nmap for the port scan of the fixed checks. The licence of nmap (NPSL 0.95) counts software that is designed to run nmap and parse its results as a derivative work, and amberowl is under Apache-2.0. That stands in the way of a published sandbox image (ADR-0041). The check only used plain connections, which need no special program: the operating system already says whether a connection was accepted, refused or not answered.

## Decision

A small helper of amberowl makes the connections. The rules of ADR-0035 stay: how many ports, one address, never this computer, rate limit, control port, time limits, comparison and no finding.

- **The helper** (`strix/core/checks/port_probe.py`) is Python with the standard library only. It is copied into the sandbox like the other helpers, so the image does not change.
- **Three answers.** Accepted is open, refused is closed, anything else is filtered. An error of the sandbox itself, like too many open files, ends the scan as failed and is never read as an answer.
- **The rate counts every packet that asks for a connection.** An attempt ends after 0.9 seconds, before the operating system repeats that packet by itself. Silent ports are asked once more after all others.
- **Result only at the end.** A scan that is stopped prints nothing, so it can never look complete.
- **Names of services.** The helper sends no data. It reads what a service says by itself, like SSH, FTP, mail servers and MySQL, on the same connection and also with a rate limit. Otherwise the result says what usually listens there ("usually redis"), only for the 100 ports of a quick scan.
- **Common ports** (`strix/core/checks/common_ports.py`). The 100 ports of a quick scan are amberowl's own choice. The larger set adds 521 ports on which modules of the Metasploit Framework (BSD-3-Clause) or nuclei templates (MIT) expect a service, and fills up to 1000 with assigned system ports from the registry of IANA (CC0). Only port numbers are taken. `scripts/common_ports.py` builds the list again. Neither code nor data of nmap is used.
- **Comparison with older scans.** The lists have another mark than those of nmap. A port that is open now counts as new only if the earlier scan asked for the same list or for all ports. A port that was open and refuses now is still `fixed`, because both scans mean the same by it.

Removing nmap, ncat and ndiff from the image, the prompts and the skills is a separate step after the removal of Caido (ADR-0040), because the fallback of the Caido proxy still runs ncat.

### Comparison with nmap

Measured on 2026-12-24 against a container with nine open ports, 57 ports that drop or reject, and the rest closed. Both scans used the rate and the options of the check.

| Ports | nmap, seconds | own, seconds | nmap, packets | own, packets | Asked by both | Different result |
|-------|----|----|----|----|----|----|
| 100 | 2 | 4 | 104 | 106 | 47 | 0 |
| 1000 | 10 | 14 | 1005 | 1009 | 260 | 0 |
| 65535 | 132 | 187 | 65591 | 65592 | 65535 | 0 of the open ports |

Packets are those that ask for a connection, counted at the target. For all ports, the output of nmap did not list the closed and filtered ones, so only the open ones were compared. IPv6 was compared with six ports, without a difference.

## Alternatives Considered

### Alternative 1: Keep nmap
- **Pros**: names services and their versions, long proven, a list of ports measured on the internet.
- **Cons**: needs a waiver of the Nmap project, or the user has to install it.
- **Why not**: the check does not need more than plain connections.

### Alternative 2: A command in Go beside the proxy
- **Pros**: faster with very high rates.
- **Cons**: has to be built into the image, and every change needs a new image.
- **Why not**: the check is limited to 500 ports per second, which Python reaches closely enough.

### Alternative 3: naabu
- **Pros**: already in the image, MIT licence.
- **Cons**: does not tell a closed port from a silent one, and its lists of common ports come from nmap.
- **Why not**: a re-test needs that difference.

## Consequences

### Positive
- The fixed checks no longer run a program under the licence of nmap.
- The scan needs no special rights in the sandbox.
- The greeting of a service is read with a rate limit too, where nmap was not asked for services at all.

### Negative
- Services that wait for the client to speak, like websites, Redis or PostgreSQL, get a guess from their port number and no version. An agent has to look.
- The larger set has 379 system ports that only fill it up. It is not ordered by how often a port is open on the internet, because no such list with a clear licence was found. `--all-ports` does not depend on it.
- The first re-test of an older scan with 100 or 1000 ports cannot say which open ports are new.

### Risks
- A target that needs more than 0.9 seconds to answer looks filtered. The control port then does not answer either, so the scan fails instead of reporting closed ports.
