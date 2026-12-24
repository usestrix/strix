# ADR-0033: Caido is replaced by mitmproxy, in steps

**Date**: 2026-12-23
**Status**: accepted; its choice of mitmproxy superseded by ADR-0039; Caido removed by ADR-0040
**Deciders**: fork maintainer

## Context

The proxy that records a scan's traffic is Caido. Caido's terms do not allow handing the caido-cli on, and its free plan can change at any time. ADR-0031 therefore builds the sandbox image on the user's computer, so the fork passes on no Caido binary. That does not remove the dependency: the agents still need Caido to work.

The owner decided to replace Caido with mitmproxy. mitmproxy is MIT licensed and already in the sandbox image.

On 2026-12-23 the proxies were measured in a container without network access. One test sent 19 odd HTTPS requests and counted how many reached the server unchanged. A second one opened new connections with 40 workers:

| Proxy | Unchanged (of 19) | New connections per second |
|-------|-------------------|----------------------------|
| mitmproxy 12.2.3, default settings | 13 | 240 |
| mitmproxy, tuned (`http2=false`, `validate_inbound_headers=false`, `connection_strategy=lazy`, `stream_large_bodies=1m`) | 15 | 240 with SQLite recording |
| the same with 4 processes | as above | 810, or 774 with SQLite recording |
| go-mitmproxy 1.9.6 | 7 | 2177 |
| goproxy 1.9.5 | 0 | 120 |
| proxify 0.0.16 | 0 | timed out |

Plain HTTP, HTTP/2 and WebSocket were not measured, and neither was Caido.

## Decision

The change is made in steps, one pull request per step:

1. A small interface, `ProxyBackend` (`strix/tools/proxy/backend.py`), is put between the proxy tools and the proxy. Caido stays behind it as the only implementation (`strix/tools/proxy/caido_backend.py`). This step changes no behaviour.
2. A mitmproxy backend follows. It records the traffic into SQLite.
3. amberowl gets its own filter language, so the agents no longer depend on Caido's HTTPQL.
4. Replays are sent by amberowl itself, byte for byte, instead of through mitmproxy.
5. Caido is removed only when every part runs on the new backend.

## Alternatives Considered

### Alternative 1: Keep Caido
- **Pros**: no change, and Caido already works for the agents.
- **Cons**: the fork depends on a proxy whose terms do not allow passing it on, and whose free plan can change.
- **Why not**: the dependency stays, and the image cannot be published.

### Alternative 2: Go proxies (go-mitmproxy, goproxy, proxify)
- **Pros**: written in Go, so a single binary.
- **Cons**: in the measurement they passed 0 to 7 of 19 odd requests unchanged.
- **Why not**: a proxy that changes the traffic would change what the scans find, and the faster one does not make up for that.

### Alternative 3: Ask Caido for permission to pass it on
- **Pros**: would allow one published image with Caido in it.
- **Cons**: the answer is not known, and a yes would still leave the free plan open to change.
- **Why not**: it is possible later, but it does not remove the dependency.

## Consequences

### Positive
- The proxy can be replaced without changing the agents' tools.
- mitmproxy is open source and already in the sandbox image.
- Each step can be tested and reverted on its own.

### Negative
- Until the switch, Caido is still used, and this step changes nothing for users.
- Recorded traffic (not replayed) is not exactly what was sent:
  - spaces around header values are lost;
  - chunk extensions are dropped;
  - odd `Transfer-Encoding` values are refused;
  - HTTP/2 is off.
- The replay and filter code has to be written and tested by amberowl.

### Risks
- Sandbox code can forge entries in the recorded history. A request id alone therefore proves nothing about what was sent.
- Replays must obey the hard scope and the upstream proxy. The scope check stays in amberowl.
- Replays carry the real values from the secrets vault (ADR-0002), so the recording stays inside the container and is not copied out.
- Caido's terms and free plan are still open questions until the switch is finished.
