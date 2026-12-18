# ADR-0004: Hard scope is opt-in and enforced in tools and at the network

**Date**: 2026-12-16 (recorded 2026-12-18)
**Status**: accepted
**Deciders**: fork maintainers

## Context

Upstream scope is advisory: the prompt tells agents what is in scope. Some engagements require a guarantee that nothing outside the agreed hosts is attacked. Most traffic runs through the shell and the browser, so checks in the request tools alone can be bypassed by any `curl`.

## Decision

`--hard-scope` turns scope into enforcement at two layers. The request tools (`repeat_request`, `diff_replay`, `probe_anomalies`) refuse other hosts, checked again after secret substitution. A warden container with `NET_ADMIN` joins the sandbox's network namespace and loads an nftables policy of drop, with a DNS resolver that adds in-scope answers to the allow sets; the sandbox itself runs without `NET_ADMIN` and `NET_RAW`. A warden that cannot start aborts the scan. Without the flag nothing changes.

## Alternatives Considered

### Alternative 1: Tool-level checks only
- **Pros**: no extra container
- **Cons**: shell and browser traffic bypass them
- **Why not**: not a guarantee

### Alternative 2: Hard scope always on
- **Pros**: safest default
- **Cons**: breaks SSO flows, CDNs and engagements with loose scope unless configured
- **Why not**: would force configuration on every user; passage hosts and allow patterns exist for those who need it

## Consequences

### Positive
- Under `--hard-scope` no process in the sandbox, root included, can reach out-of-scope hosts; refused connections are recorded in `run.json`.

### Negative
- Docker-only; FUSE mounts and a TUN device are refused at start, and VPN tunnels or an upstream proxy do not work (the warden drops that traffic).
- nmap falls back to connect scans.

### Risks
- DNS rebinding to private ranges: answers in private, link-local and reserved ranges are refused unless allowed explicitly.
