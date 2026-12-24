# ADR-0034: Traffic is searched with amberowl's own filter language

**Date**: 2026-12-23
**Status**: accepted
**Deciders**: fork maintainer

**Note (2026-12-24)**: the tools use this language since ADR-0040 removed Caido. The Consequences that say nothing uses the modules yet, and that the tools must be rewritten, describe the state before that switch.

## Context

The agents search the recorded traffic with HTTPQL, the query language of Caido. The `list_requests` tool sends the filter to Caido.

ADR-0033 replaces Caido with mitmproxy. Step 3 of that plan gives amberowl its own filter language, so the agents no longer depend on HTTPQL.

The modules `strix/tools/proxy/history_filter.py` and `strix/tools/proxy/history_store.py` are written. Nothing uses them yet.

## Decision

amberowl uses a small language of its own, in the style of common search fields:

```
host=shop.test status>=400 -ext=js (path:admin OR request:"api key")
```

- A term is a field, an operator and a value.
- `=` means is, `:` means contains, `~` means regular expression, and `<`, `>`, `<=`, `>=` compare numbers and times. `!=` is the opposite of `=`.
- A space between terms means AND. `OR`, `-` and `NOT` work as usual, and parentheses group terms.
- A bare word with no field searches the request and the response.
- Quotes hold values with spaces, parentheses or quotes. Inside quotes, `\"` is a quote and `\\` is a backslash.
- The fields are: `id`, `host`, `port`, `scheme` (http or https), `method`, `path`, `query`, `ext`, `source` (proxy or replay), `protocol` (http1, http2 or websocket), `time`, `request`, `status`, `size`, `duration`, `response`.
- Each field allows only some operators. For example, `status` allows `=`, `:`, `!=`, `>`, `>=`, `<`, `<=`, and `request` allows `:` and `~`.
- On numbers, `:` means `=`.
- `field:*` is true when the field has a value at all.
- Upper and lower case are ignored for `:` on every field, and for `=` on `host`, `method` and `ext`. `=` on `path` and `query`, and `~`, are case-sensitive.
- Times: `time>=-1h` counts back from now. The units are s, m, h, d and w. An absolute time is ISO 8601, such as `2026-01-31T14:00:00Z`. Without a zone it is taken as UTC. All terms of one filter use the same moment. `=` and `!=` compare the whole day when only a date is given, else the whole second. They do not work with times counted back from now.
- `describe_fields()` gives, for each field, its type, its operators and its meaning, in a form a program can read. The descriptions of the tools can be built from it.
- Limits: 4000 characters, 200 terms, 10 of them for whole requests and responses, 30 levels of parentheses.
- An error tells the agent what is wrong and how to write the term. It also has a `code`: `syntax`, `limit`, `unknown_field`, `invalid_operator` or `invalid_value`.
- For an unknown field or a wrong operator the error has a `suggestion`, a filter that compiles, such as `status=200` for `staus=200`. It is empty when no such filter is found, and for the other errors.
- Every value goes to SQLite as a bound parameter. The agent never writes SQL.
- The traffic is kept in one SQLite file. It uses WAL mode, several proxy processes may write to it, and it waits up to 10 seconds for a lock.
- The file is created with rights 0600. It stays in the sandbox.

## Alternatives Considered

### Alternative 1: Keep HTTPQL
- **Pros**: the tool texts and skills could stay as they are.
- **Cons**: it belongs to Caido, which amberowl no longer uses after the switch, and it can do more than the agents need.
- **Why not**: only the agents write filters, so nothing has to stay compatible. The fields come from what amberowl's own tools search for.

### Alternative 2: Raw SQL for the agents
- **Pros**: no language to write.
- **Cons**: easy to get wrong, and it shows the database schema to the model.
- **Why not**: a wrong query fails in ways that are hard to explain, and the schema would become part of every prompt.

### Alternative 3: mitmproxy's own filter expressions
- **Pros**: already part of mitmproxy.
- **Cons**: they work on flows in memory, not on the database.
- **Why not**: the traffic is searched in the SQLite file, so the filter has to become SQL.

## Consequences

### Positive
- A small language is easier to test and easier to explain in the tool text.
- Values are bound parameters, so a filter cannot change the SQL it runs in.
- Errors show the agent how to fix a filter.

### Negative
- The tool texts and skills must be rewritten when the switch comes.
- Saved HTTPQL examples no longer work after the switch.
- Nothing uses the modules yet, so the new language is not yet checked against real scans.

### Risks
- `~` can run for a very long time on hostile bodies, because Python's `re` has no time limit, and a search through all bodies of a long scan takes seconds. The service that offers searches must run them in a process that it can kill.
- Sandbox code can still change the recorded history (see ADR-0033), so an entry shows what was recorded, not what happened.
