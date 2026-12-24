---
# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
name: python
description: Run Python through exec_command in the SDK sandbox. Use the image-baked proxy_api module to search and repeat recorded traffic from Python scripts.
---

# Python In The Sandbox

Use `exec_command` for Python. There is no separate Python executor.

Prefer writing reusable scripts to a `.py` file and running them with
`python3 <name>.py`. For short one-off transformations, `python3 -c` or a
small here-document is fine.

The `shell` parameter on `exec_command` is for swapping POSIX shells
(`bash`/`zsh`/`sh`), not for picking interpreters. Put the interpreter
invocation in `cmd` instead: `cmd="python3 -c '...'"`, not
`shell=python3, cmd="..."`. The `shell=<interpreter>` shortcut breaks
in subtle ways — `python3` works only with `login=False` (because the
SDK adds `-l`/`-i`), and other interpreters (`node`, `ruby`, `perl`)
take `-e` not `-c` so they fail even with `login=False`.

## Proxy Automation From Python

The sandbox image includes a `proxy_api` module. Import it explicitly when
Python code needs the recorded traffic or has to send requests again:

```python
from proxy_api import (
    list_requests,
    list_sitemap,
    repeat_request,
    scope_rules,
    send_request,
    view_request,
    view_sitemap_entry,
)
```

These are plain functions, not async. They may run in several threads at once:

```python
from concurrent.futures import ThreadPoolExecutor

from proxy_api import list_requests, repeat_request, view_request

page = list_requests("method=POST path:/api/", first=50)
candidates = []
for row in page.rows:
    raw = view_request(row.request.id).request_raw
    if b"id=" in raw or b"user=" in raw:
        candidates.append(row.request.id)
print(page.total, "matches,", candidates[:10])


def try_id(number):
    outcome = repeat_request(candidates[0], {"params": {"id": number}})
    return number, outcome.request_id, outcome.elapsed_ms, (outcome.response_raw or b"")[:200]


with ThreadPoolExecutor(5) as pool:
    for result in pool.map(try_id, range(1, 20)):
        print(*result)
```

Available helpers:

- `list_requests(search=None, first=50, after=None, sort_by="timestamp", sort_order="desc", scope_id=None)`: `search` is written as in the `list_requests` tool. The page has `.rows`, `.total`, `.has_next` and `.end_cursor`; a row has `.request` (`id`, `host`, `port`, `method`, `path`, `query`, `is_tls`, `created_at`) and `.response` (`status_code`, `length`, `roundtrip_ms`) or `None`.
- `view_request(request_id)` returns `.request`, `.request_raw`, `.response_raw` (bytes) and `.note`.
- `repeat_request(request_id, modifications={...})` sends a recorded request again, with `url`, `params`, `headers`, `body` or `cookies` changed and every other byte as it was. It returns `.ok`, `.request_id` (its own id in the history), `.response_raw`, `.elapsed_ms`, `.error` and `.note`.
- `send_request(raw, host="shop.test", port=443, is_tls=True)` sends exactly these bytes, valid HTTP or not. Use it for request smuggling and other malformed requests. A first line that ends in `HTTP/2` is sent as HTTP/2.
- `list_sitemap(parent_id=None, scope_id=None, depth="DIRECT", page=1)` walks hosts, folders and endpoints. Pass an entry's `id` as `parent_id`; `depth="ALL"` lists every endpoint below it.
- `view_sitemap_entry(entry_id)` returns one entry with its parameters and its 30 newest requests.
- `scope_rules(action, allowlist=None, denylist=None, scope_id=None, scope_name=None)` manages named filters for the recorded traffic.

A mistake, such as a filter that cannot be read, raises an exception whose text says
how to fix it.

For one-off arbitrary requests (e.g. probing a fresh endpoint, hitting an
external API), use `exec_command` with `curl` / `httpx` / `requests`. The
sandbox's `HTTP_PROXY` env routes all such traffic through the recording proxy
automatically, so it shows up in `list_requests` and you can use
`repeat_request` to replay-and-modify any of it.

## Workflow

For iterative exploit work, put code in a file:

```text
1. Create or edit a task-unique script (e.g. `poc_<task-id>.py`, so it can't
   clobber a project file or another agent's script) with `apply_patch`.
2. Run it with `exec_command`: `python3 poc_<task-id>.py`.
3. Edit and rerun until the proof-of-concept is reliable.
```

## Installing extra packages

The sandbox's Python lives in `/app/.venv`, and it is the active virtualenv
(`python3` / `pip` already resolve to it). The following common libraries are
**pre-installed** — import them directly, no install step needed:
`requests`, `httpx`, `beautifulsoup4` (`bs4`), `lxml`, `pyjwt` (`jwt`),
`cryptography`.

To add a one-off dependency for an exploit script, use `uv` (already in the
image and much faster than pip):

```bash
uv pip install --python /app/.venv/bin/python <package>
```

Plain `pip install <package>` also works because the venv is active. Install
before you import, so scripts don't fail with `ModuleNotFoundError`.
