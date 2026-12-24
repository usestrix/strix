# ADR-0044: Calls go over an open channel, and a search index narrows the searches

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

## Context

ADR-0040 has each call of a proxy tool start `proxy_api.py` in the sandbox, and the start of Python is most of the time of a call. Each request was passed on the command line, where other programs of the sandbox could read the filled-in secrets; large ones went through a file. Searches read every entry of the history, so they slow down as the history grows.

## Decision

The host keeps `proxy_api.py serve` running in the sandbox over one Docker exec stream, and sends each call as a line of JSON. A background process, `proxy_api.py index`, fills a trigram search index beside the history. The index only narrows a search; every hit is compared with the entry, and entries not yet indexed are read as before.

## Alternatives Considered

### Alternative 1: A published port with a token in the sandbox
- **Pros**: the host calls the proxy directly, with no exec stream.
- **Cons**: a port that the host can reach is a way in for other programs on the computer, and the token has to be stored and sent with each call. A page in the sandbox's browser could try the password, as ADR-0040 says.
- **Why not**: the channel needs no port and no token, so no other program on the computer can reach the proxy.

### Alternative 2: Triggers or the index inside the recorder
- **Pros**: the index is always current, and there is no second process.
- **Cons**: the recorder would do the index work for each exchange, on the path that must stay fast. This was not measured.
- **Why not**: the recording is what must not slow down. The index is filled by a separate process at the lowest priority, which reads the history and does not block the recorder (`tests/test_history_index.py` checks this).

### Alternative 3: Another database
- **Pros**: a database built for full-text search may be faster and need less space.
- **Cons**: a second store has to stay in step with the history that the Go recorder writes, and its program or library has to be in the sandbox image.
- **Why not**: SQLite, which the history already uses, has the FTS5 search the index needs, and the index is a file of its own beside the history.

## Consequences

### Positive
- A call no longer starts Python. The measured times are in [the proxy guide](../tools/proxy.mdx).
- Requests are not on a command line or in a file in the sandbox.
- The results of a search are the same with a current index, an old one or none, and `tests/test_history_index.py` checks this.

### Negative
- The index file was about 45 % of the size of the history in the measurement, and building it took 31 seconds for 100,000 entries of about 2 KB.
- While the index was being filled, the proxy recorded about 14,800 requests per second under full load, against about 19,500 to 23,700 with the index paused.
- The index does not help regular expressions, texts under 3 characters, texts with non-ASCII letters, negations, or texts that many entries contain. Those searches read every entry, as before.
- Up to 8 idle processes are kept, each with its own connection to the history. Their memory was not measured.

### Risks
- A fault in the channel affects every call. `tests/test_sandbox_backend.py` and `tests/test_sandbox_live.py` run it in the real sandbox image.
- An index that is broken is deleted with its write-ahead files and built again from the history. The index holds nothing that the history lacks.
- Measured only with 100,000 entries, on one setup. Other history sizes and hardware are not measured.
