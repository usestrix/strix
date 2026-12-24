# ADR-0039: The recording proxy is amberowl's own, written in Go

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

**Note (2026-12-24)**: the proxy tools use this proxy since ADR-0040 removed Caido. The sentence in Decision that says the proxy tools still use Caido describes the state when this record was written.

**Note (2026-12-24)**: since ADR-0046 the command is named `owlpellet`. Where this record says `amberowl-proxy`, it means the same program.

## Context

ADR-0033 replaces Caido in steps, and ADR-0036 has mitmproxy record the traffic. A scan needs the bytes that were sent, so a proxy that changes them changes what the scan finds. On 2026-12-24 mitmproxy was measured again and changed the traffic: 13 and 12 of 19 odd requests reached the target unchanged, and it was much slower than a direct connection. It also failed a gRPC stream and does not pass HTTP/2 without TLS.

Both tables below were measured in a container without network access. The load generator shares the CPU with the proxy, so the numbers are not limits of a real network. The first table is `benchmarks/proxy_bench.py`: mitmproxy ran with 4 processes and no recording, amberowl's proxy with one process and recording every exchange. The second table was measured with the real gRPC library and is not part of `proxy_bench.py`. Every request in it was in the history.

| Proxy | Unchanged of 19, HTTPS | Unchanged of 19, HTTP | New connections/s, HTTPS | New connections/s, HTTP | Requests/s on reused connections |
|-------|----|----|----|----|----|
| direct | 19 | 19 | 6508 | 18406 | 158210 |
| mitmproxy x4, no recording | 13 | 12 | 664 | 1805 | 5274 |
| amberowl, with recording | 19 | 19 | 2428 | 14411 | 31914 |

| Traffic (requests/s) | direct | mitmproxy x4, no recording | amberowl, with recording |
|-------|----|----|----|
| HTTP/2 | 84373 | 2061 | 45546 |
| gRPC over TLS, single requests | 101308 | 3549 | 58462 |
| gRPC over TLS, streams | 113594 | failed | 75109 |
| WebSocket messages | 303639 | 11674 | 52154 |
| WebSocket, compressed | 315294 | 9790 | 21785 |

## Decision

amberowl's recording proxy is written in Go in `containers/proxy` (command `amberowl-proxy`). It replaces the mitmproxy recorder, which is deleted. The proxy tools still use Caido until a later step, so the new proxy is not in use yet.

- Bytes pass unchanged, and only a copy is parsed. Inside TLS, each side has its own TLS connection to the proxy. A parsing error ends the recording of that connection, not the traffic. One exception: a plain HTTP request has its absolute address turned into a path and `Proxy-Connection` removed, as a client sends it without a proxy.
- The target chooses the TLS protocol first, and the client gets the same ALPN. So HTTP/2, gRPC and WebSocket work and are recorded, and HTTP/2 without TLS works inside a CONNECT tunnel.
- TLS to the target has three stages. Go's TLS comes first. OpenSSL is used for what Go cannot do, such as the DHE key exchange of old servers. If neither can open the connection, it is passed on unread, and the history says so in a note.
- Request and response bodies are recorded up to 1 MiB. A response is stored unpacked (gzip, deflate, br, zstd), and the unpacked result is cut at 1 MiB.
- Entries are written directly to SQLite, in the tables that `strix/tools/proxy/history_store.py` searches. When the writer falls behind, the traffic waits. An entry is lost only when the file cannot be written, with a line in the log.
- Two reviews (Go and security) found 22 points. All were fixed except two that only touch the record, not the traffic: an extra entry marks a connection that could not be read further, and there is no limit on the streams a client in the sandbox may open.

## Alternatives Considered

### Alternative 1: mitmproxy
- **Pros**: already in the sandbox image, and ADR-0036 uses it.
- **Cons**: 13 and 12 of 19 odd requests reached the target unchanged, it is much slower, and it fails a gRPC stream and HTTP/2 without TLS.
- **Why not**: a proxy that changes the traffic changes what the scans find.

### Alternative 2: Rust
- **Pros**: the same prototype was written in Rust.
- **Cons**: as exact as Go, but slower: 2674 against 2870 new HTTPS connections/s, and 60318 against 80217 requests/s on reused connections.
- **Why not**: no gain, and Go is already in the repository.

### Alternative 3: An append-only log beside the database
- **Pros**: fastest to write, at 500,000 entries/s.
- **Cons**: two sources of truth, a half-written last entry after a crash, and an index and its own search tools would be needed. SQLite costs about a third of the throughput on reused connections (42,000 against 61,000 requests/s with the same build in one run; the table above comes from another run), but the file stays intact after a hard kill.
- **Why not**: the search language and the replays would have to read two formats.

### Alternative 4: DuckDB
- **Pros**: fast bulk writes, 26,430 entries/s.
- **Cons**: single writes reach only 2,314 entries/s, far below the request rates above.
- **Why not**: the search language is built on SQLite, and the writer needs single writes as well.

## Consequences

### Positive
- All 19 odd requests reach the target unchanged over HTTPS and HTTP.
- Faster than mitmproxy without recording, and it records every exchange.
- One binary in the sandbox, in the same repository as the rest of the code.

### Negative
- Through OpenSSL only HTTP/1.1 is offered, so an old server that needs OpenSSL cannot be reached over HTTP/2.
- The proxy does not check the target's certificate, so targets with bad certificates work.
- A plain HTTP request is changed as described in the Decision. A replay therefore needs amberowl's own sender.
- An exchange is not in the history while it runs. A long stream appears when it ends.
- The history holds the response body unpacked, not as it came over the wire. A body cut at 1 MiB is marked in the entry's notes.
- HTTP/3 (QUIC) is not supported. Client certificates through the proxy are not supported. HTTP/2 that starts with the preface, without TLS and outside a CONNECT tunnel, is refused.

### Risks
- With a full disk, or when the file cannot be written, entries are lost, with a line in the log. On shutdown the writer gets 10 seconds; entries not written by then are lost, with a line in the log.
- The measurements are from one container without network access, on one machine.
- The Rust and DuckDB figures come from prototypes that are not in the repository.
