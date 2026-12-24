# ADR-0035: The fixed checks scan the ports of the hosts the user named

**Date**: 2026-12-23
**Status**: accepted; its choice of nmap superseded by ADR-0043, its rule that all ports need a deep scan by ADR-0048
**Deciders**: fork maintainer

> The rules of this check still hold. Since ADR-0043 a helper of amberowl makes the connections instead of nmap, and a service is no longer asked for its name and version.

## Context

Which ports of a target are open decides what else there is to test, and agents often did not look. A port scan is also the loudest of the standard checks: a firewall can block the sender, and then every later check measures the firewall. "Not open" is weak proof too, because a dropped packet looks the same as a closed service.

## Decision

The checks of ADR-0029 scan the host of every web target once, with nmap and plain connections.

- **Depth.** `quick` asks for the 100 most common TCP ports, `standard` and `deep` for 1000 and for the service behind the open ones. All 65535 ports only with `--all-ports`, which needs a deep scan. A resumed scan keeps that consent, another scan never takes it over.
- **Only what the user named.** No host that was found or that the target leads to. Never this computer: there only the given port belongs to the target. Not outside `--hard-scope`, and not with an upstream proxy, which nmap would go around.
- **One address.** The name is looked up once in the sandbox, and every run gets that address. A re-test takes the address of the earlier scan if the name still leads to it.
- **Gentle.** At most half of the rate limit. If the ports do not fit into the time at that rate, a smaller set is scanned and the result says so. With a rate limit the service is not asked for, because nmap does not count those connections.
- **Last.** The scan runs after all other checks, so that a target that blocks it cannot spoil them.
- **A control port.** A second small run asks for the port of the target itself. If it does not answer, the scan failed and proves nothing.
- **No finding.** Open ports beside the website become one coverage row that an agent confirms. A failed scan is not handed to an agent to repeat, who would do it faster than allowed.
- **Comparison.** The second run also asks for the ports of the earlier scan. `fixed` needs a refused connection. A port that gives no answer is `gone`. A port is `new` only if the earlier scan asked for the same ports, and nothing is compared when the name leads to another address.

## Alternatives Considered

### Alternative 1: naabu
- **Pros**: faster, already in the image.
- **Cons**: does not tell a closed port from one that does not answer, and does not name the service.
- **Why not**: a re-test needs that difference.

### Alternative 2: SYN scan
- **Pros**: faster, fewer entries in the logs of the target.
- **Cons**: needs raw sockets, which a hard scope takes away from the sandbox.
- **Why not**: the same scan would behave differently with and without the scope.

### Alternative 3: All ports in every deep scan
- **Pros**: finds services on unusual ports.
- **Cons**: long, easy to notice, and often not covered by the permission to test a website.
- **Why not**: the user has to decide that.

## Consequences

### Positive
- Every scan of a remote web target knows its open ports, without model costs.

### Negative
- A target given as a bare IP address gets no port scan, because the fixed checks work on web addresses.
- UDP is not scanned.

### Risks
- A target may block the sender after the scan, which also affects the agents. `--checks classic` leaves the checks out.
- An open port can belong to a load balancer or another customer of the same host. An agent has to judge that.
