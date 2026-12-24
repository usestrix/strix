# ADR-0036: mitmproxy records the traffic

**Date**: 2026-12-23
**Status**: superseded by ADR-0039
**Deciders**: fork maintainer

## Context

ADR-0033 replaces Caido with mitmproxy in steps. This step is the part that records a scan's traffic into SQLite. The history file and the search language are written (`strix/tools/proxy/history_store.py`, ADR-0034, `strix/tools/proxy/history_filter.py`), but the proxy tools still use Caido.

mitmproxy has to be started in a way that keeps the first requests, takes connections from several processes, and does not run out of memory on large or endless bodies.

## Decision

The recorder is an addon of mitmdump that amberowl starts on its own:

```
python3 -m strix.tools.proxy.recorder HISTORY_FILE [options of mitmdump]
```

- Several processes listen on one port and write to one SQLite file. The port is shared by a patch to `asyncio.start_server`, which mitmproxy does not offer as an option.
- Bodies pass through as they arrive. The recorder keeps only the first 1 MiB of each body as it came over the wire. A response body is then unpacked (gzip, deflate, br, zstd), and the unpacked result is cut at 1 MiB as well. A body that cannot be unpacked is kept as it came.
- A chunked request body is kept as one chunk, so that the request can be sent again.
- An exchange is recorded when its request and its response have ended, when it fails, when the client leaves, or when the proxy stops. A note says what is missing. Entries are written in batches of up to 50 by a thread of their own.
- When the writer falls behind, the proxy waits. An entry is only lost, with a line in the log, when the file cannot be written, for example because the disk is full.
- mitmproxy runs with `validate_inbound_headers=false` and `connection_strategy=lazy`.
- A client gets HTTP/2 only if it offers nothing else, as clients for gRPC do. The others get HTTP/1.1, which keeps the order and case of headers. The target is offered the same as the client.
- Each WebSocket message is an entry of its own, with the protocol `websocket`: in the request if the client sent it, else in the response.
- Headers that come after a body, such as `grpc-status`, are recorded with the other headers.

Measured on 2026-12-23 with `benchmarks/proxy_bench.py`, in a container without network access, with 4 processes (last run):

| Proxy | Unchanged of 19, HTTPS | Unchanged of 19, HTTP | New connections/s, HTTPS | New connections/s, HTTP | Requests/s on reused connections |
|-------|----|----|----|----|----|
| direct | 19 | 19 | 6881 | 18366 | 132018 |
| mitmproxy | 13 | 12 | 677 | 1847 | 5374 |
| mitmproxy with recorder | 15 | 14 | 628 | 1420 | 2536 |

No request was lost under load.

Still changed by mitmproxy, even with these options: spaces around header values, an empty header gets a space, chunk extensions are dropped, and `Transfer-Encoding: xchunked` is refused. Over plain HTTP, a path with bytes outside ASCII is refused as well. A replay therefore needs a sender of amberowl's own.

Limits: an exchange is not in the history while it runs. A client that offers both HTTP/2 and HTTP/1.1, such as curl by default, gets an error from a target that speaks only HTTP/2; `curl --http2-prior-knowledge` works. HTTP/2 without TLS, which some gRPC targets use, does not get through mitmproxy. A WebSocket message is held in memory until it is complete.

Nothing uses the recorder yet. Switching the proxy tools to it is a later step.

## Alternatives Considered

### Alternative 1: A script loaded with `-s`
- **Pros**: no change to how mitmdump is started.
- **Cons**: mitmproxy loads such a script after it already takes connections, so the first requests are missing.
- **Why not**: the history has to hold every request.

### Alternative 2: Copy whole bodies
- **Pros**: the history holds the exact body.
- **Cons**: a large download or an endless stream costs memory and time, and a few kilobytes of compressed body can unpack to gigabytes.
- **Why not**: the copy is cut at 1 MiB, and the robustness checks of `proxy_bench.py` cover a stream, a 100 MiB download and a compressed bomb.

### Alternative 3: Go proxies
- **Pros**: faster, a single binary.
- **Cons**: passed 0 to 7 of 19 odd requests unchanged in the measurement of ADR-0033.
- **Why not**: see ADR-0033.

## Consequences

### Positive
- The history gets every finished request, even under load, and the first requests are not missing.
- Memory stays bounded for large and endless bodies.
- A crash leaves an intact SQLite file, which `proxy_bench.py` checks.

### Negative
- A request that has not ended yet is not in the history, so a long stream shows up only when it closes.
- The history holds the request head as mitmproxy passed it on, and the response body without its chunk framing and compression.
- Headers and framing are changed as listed above, so a replay needs amberowl's own sender.

### Risks
- A body that is cut at 1 MiB is marked in the entry's notes, but a search does not see the rest.
- The sandbox code can still write to the history (ADR-0033), so an entry shows what was recorded, not what happened.
- The measurement ran in one container without network access. It is not a measurement on a real network.
