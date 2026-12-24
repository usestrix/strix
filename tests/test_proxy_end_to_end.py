"""The real proxy, the real history and the modules of the image, against a local target.

Only the container is missing: ``LocalSandbox`` runs here what would run in there.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import sqlite3
import subprocess
import sys
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlsplit

import pytest
from agents.tool_context import ToolContext

from strix.agents.factory import _masked
from strix.core import secrets_vault
from strix.core.secrets_vault import SecretVault
from strix.tools.diff_replay.tools import diff_replay
from strix.tools.proxy import tools
from strix.tools.proxy.backend import ProxyError, Target
from strix.tools.proxy.sandbox_backend import SandboxBackend
from tests.proxy_sandbox import LocalSandbox, copy_sandbox_modules, running_proxy


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


class _Shop(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        sent = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        said = {
            "path": self.path,
            "body": json.loads(sent) if sent.startswith("{") else sent,
            "user": self.headers.get("X-User", ""),
        }
        body = json.dumps(said).encode()
        self.send_response(404 if self.path.startswith("/nothing") else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET  # noqa: N815

    def log_message(self, *_: Any) -> None:
        pass


@pytest.fixture(scope="module")
def shop() -> Iterator[int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Shop)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture
def sandbox(tmp_path: Path, proxy_program: Path) -> Iterator[LocalSandbox]:
    with running_proxy(tmp_path, proxy_program) as running:
        yield running


def _through(sandbox: LocalSandbox, raw: bytes) -> bytes:
    """What a client of the proxy gets for these bytes."""
    with socket.create_connection(("127.0.0.1", sandbox.port), timeout=20) as client:
        client.sendall(raw)
        client.shutdown(socket.SHUT_WR)
        return b"".join(iter(lambda: client.recv(65536), b""))


def _browse(sandbox: LocalSandbox, port: int, path: str, headers: str = "", body: str = "") -> None:
    method = "POST" if body else "GET"
    length = f"Content-Length: {len(body)}\r\n" if body else ""
    answer = _through(
        sandbox,
        f"{method} http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
        f"{headers}{length}Connection: close\r\n\r\n{body}".encode(),
    )
    assert answer.startswith(b"HTTP/1.1 "), answer


async def _say(sandbox: LocalSandbox, tool: Any, **arguments: Any) -> dict[str, Any]:
    encoded = json.dumps(arguments)
    ctx = ToolContext(
        {"proxy": SandboxBackend(sandbox.open_channel), "agent_id": "a", "coverage_tools": False},
        tool_name=tool.name,
        tool_call_id="c1",
        tool_arguments=encoded,
    )
    answer: dict[str, Any] = json.loads(str(await tool.on_invoke_tool(ctx, encoded)))
    return answer


async def test_browse_find_change_and_send_again(sandbox: LocalSandbox, shop: int) -> None:
    _browse(sandbox, shop, "/api/orders?id=1", "X-User: alice\r\nx-ODD:  kept \r\n")
    _browse(sandbox, shop, "/nothing")

    found = await _say(sandbox, tools.list_requests, search="path:/api status=200")
    assert found["total_matches"] == 1
    number = found["entries"][0]["request"]["id"]
    seen = await _say(sandbox, tools.view_request, request_id=number)
    assert "x-ODD:  kept " in seen["content"]
    answer = await _say(sandbox, tools.view_request, request_id=number, part="response")
    assert '"user": "alice"' in answer["content"]

    replay = await _say(
        sandbox,
        tools.repeat_request,
        request_id=number,
        modifications={"params": {"id": "2"}, "headers": {"X-User": "bob"}},
    )
    assert replay["success"] is True, replay
    said = json.loads(replay["response"]["body"])
    assert (said["path"], said["user"]) == ("/api/orders?id=2", "bob")

    replays = await _say(sandbox, tools.list_requests, search="source=replay")
    assert [entry["request"]["id"] for entry in replays["entries"]] == [replay["request_id"]]
    sent = await _say(sandbox, tools.view_request, request_id=replay["request_id"])
    assert "x-ODD:  kept " in sent["content"]


async def test_sitemap_health_and_filters(sandbox: LocalSandbox, shop: int) -> None:
    _browse(sandbox, shop, "/api/orders", body="a=1&b=2")
    _browse(sandbox, shop, "/nothing")
    root = f"http://127.0.0.1:{shop}/"

    tree = await _say(sandbox, tools.list_sitemap)
    assert [entry["id"] for entry in tree["entries"]] == [root]
    below = await _say(sandbox, tools.list_sitemap, parent_id=root, depth="ALL")
    assert [entry["id"] for entry in below["entries"]] == [f"POST {root}api/orders"]
    assert below["hidden_without_content"] == 1
    entry = await _say(sandbox, tools.view_sitemap_entry, entry_id=f"POST {root}api/orders")
    assert entry["entry"]["requests"] == 1
    health = await _say(sandbox, tools.target_health)
    assert health["hosts"][0]["status_counts"] == {"200": 1, "404": 1}
    made = await _say(
        sandbox, tools.scope_rules, action="create", scope_name="x", denylist=["127.*"]
    )
    hidden = await _say(sandbox, tools.list_requests, scope_id=made["scope"]["id"])
    assert hidden["entries"] == []


async def test_identities_are_compared_through_the_proxy(sandbox: LocalSandbox, shop: int) -> None:
    _browse(sandbox, shop, "/api/orders/7", "Authorization: Bearer alice-token\r\n")
    answer = await _say(sandbox, diff_replay, request_ids=["1"], identities=["anonymous"])
    assert answer["success"] is True, answer
    assert answer["targets"][0]["request_id"] == "1"
    replays = await _say(sandbox, tools.list_requests, search="source=replay -request:alice-token")
    assert replays["total_matches"] >= 1


def _dead_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        return int(listener.getsockname()[1])


async def test_a_dead_target_is_no_answer(sandbox: LocalSandbox) -> None:
    dead = _dead_port()
    answer = _through(sandbox, f"GET http://127.0.0.1:{dead}/ HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert answer.startswith(b"HTTP/1.1 502 ")
    assert b"amberowl proxy: " in answer
    found = await _say(sandbox, tools.list_requests, search="-status:*")
    number = found["entries"][0]["request"]["id"]
    assert found["entries"][0]["response"] is None
    seen = await _say(sandbox, tools.view_request, request_id=number, part="response")
    assert "refused" in seen["error"]
    replay = await _say(sandbox, tools.repeat_request, request_id=number)
    assert replay["success"] is False
    assert "refused" in replay["error"]


async def test_a_mistake_in_the_filter_reaches_the_agent(sandbox: LocalSandbox) -> None:
    answer = await _say(sandbox, tools.list_requests, search="statuss=1")
    assert "Try: status=1" in answer["error"]


async def test_scripts_in_the_sandbox_have_the_same_functions(
    sandbox: LocalSandbox, shop: int
) -> None:
    _browse(sandbox, shop, "/api/orders?id=1")
    said = json.loads(
        sandbox.run(
            f"""
import json
page = list_requests("method=GET", first=5)
number = page.rows[0].request.id
again = repeat_request(number, {{"params": {{"id": "9"}}}})
raw = b"GET /raw HTTP/1.1\\r\\nHost: x\\r\\nX-Bad : 1\\r\\n\\r\\n"
sent = send_request(raw, host="127.0.0.1", port={shop}, is_tls=False)
scope = scope_rules("create", scope_name="s", allowlist=["127.*"])
print(json.dumps({{
    "total": page.total,
    "again": response_summary(again.response_raw),
    "exact": view_request(sent.request_id).request_raw == raw,
    "hosts": len(list_sitemap(scope_id=scope.id)["entries"]),
    "entry": view_sitemap_entry("GET http://127.0.0.1:{shop}/raw")["entry"]["requests"],
}}))
"""
        )
    )
    assert json.loads(said["again"]["body"])["path"] == "/api/orders?id=9"
    del said["again"]
    assert said == {"total": 1, "exact": True, "hosts": 1, "entry": 1}


async def test_agents_and_traffic_at_the_same_time(sandbox: LocalSandbox, shop: int) -> None:
    _browse(sandbox, shop, "/first")
    backend = SandboxBackend(sandbox.open_channel)
    target = Target("127.0.0.1", shop, is_tls=False)

    def load() -> None:
        for number in range(60):
            _browse(sandbox, shop, f"/load/{number}")

    replays, lists, _ = await asyncio.gather(
        asyncio.gather(
            *(
                backend.replay(f"GET /r{n} HTTP/1.1\r\nHost: x\r\n\r\n".encode(), target)
                for n in range(8)
            )
        ),
        asyncio.gather(*(backend.list_requests(filter_="host=127.0.0.1") for _ in range(8))),
        asyncio.to_thread(load),
    )
    for number, replay in enumerate(replays):
        assert replay.ok, replay
        assert f'"path": "/r{number}"'.encode() in (replay.response_raw or b"")
    assert all(page.rows for page in lists)
    everything = await backend.list_requests(filter_="host=127.0.0.1")
    assert everything.total == 69


async def test_a_large_request_and_a_large_answer(sandbox: LocalSandbox, shop: int) -> None:
    backend = SandboxBackend(sandbox.open_channel)
    body = b"x" * 400_000
    raw = b"POST /big HTTP/1.1\r\nHost: x\r\nContent-Length: 400000\r\n\r\n" + body
    outcome = await backend.replay(raw, Target("127.0.0.1", shop, is_tls=False))
    assert body in (outcome.response_raw or b"")
    exchange = await backend.get_exchange(outcome.request_id or "")
    assert exchange is not None
    assert exchange.request_raw == raw


async def test_a_proxy_that_is_down_is_named(
    sandbox: LocalSandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox.port = _dead_port()
    real = sandbox.python
    monkeypatch.setattr(
        sandbox, "python", lambda code, *a: real("proxy_api._START_SECONDS = 0.2; " + code, *a)
    )
    with pytest.raises(ProxyError, match="did not start"):
        await SandboxBackend(sandbox.open_channel).list_scopes()


async def test_a_restarted_proxy_continues_the_history(
    tmp_path: Path, proxy_program: Path, shop: int
) -> None:
    with running_proxy(tmp_path, proxy_program) as first:
        _browse(first, shop, "/one")
    (tmp_path / "ca").rename(tmp_path / "old-ca")
    with running_proxy(tmp_path, proxy_program) as second:
        _browse(second, shop, "/two")
        found = await _say(second, tools.list_requests, sort_order="asc")
    assert [entry["request"]["path"] for entry in found["entries"]] == ["/one", "/two"]


def test_the_modules_of_the_image_need_nothing_else(tmp_path: Path) -> None:
    copy_sandbox_modules(tmp_path)
    # -I -S: neither the repository nor any installed package is importable.
    code = f"import sys; sys.path.insert(0, {str(tmp_path)!r}); import proxy_api"
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-S", "-c", code], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr


async def test_a_call_starts_no_program(sandbox: LocalSandbox, shop: int) -> None:
    _browse(sandbox, shop, "/")
    backend = SandboxBackend(sandbox.open_channel)
    for _ in range(20):
        await backend.list_requests()
    assert len(sandbox.programs) == 2  # the first one only waited for the proxy


async def test_the_first_call_may_come_before_the_proxy(sandbox: LocalSandbox) -> None:
    sandbox.history = sandbox.history.parent / "not-yet" / "history.db"
    backend = SandboxBackend(sandbox.open_channel)
    await backend._run("wait", {}, 10)
    sandbox.history.parent.mkdir()
    assert await backend.list_scopes() == []


async def test_a_search_that_hangs_is_ended(sandbox: LocalSandbox, shop: int) -> None:
    """Python cannot interrupt a regular expression, so the process has to end."""
    _browse(sandbox, shop, f"/{'a' * 60}")
    backend = SandboxBackend(sandbox.open_channel)
    with pytest.raises(ProxyError, match="longer than 1 seconds"):
        await backend._call("list_requests", seconds=1, filter_='path~"(a+)+$b"')
    sandbox.programs[1].wait(10)
    assert (await backend.list_requests()).total == 1


async def test_an_agent_may_end_every_python(sandbox: LocalSandbox, shop: int) -> None:
    _browse(sandbox, shop, "/")
    backend = SandboxBackend(sandbox.open_channel)
    await backend.list_requests()
    sandbox.programs[1].kill()
    sandbox.programs[1].wait(10)
    assert (await backend.list_requests()).total == 1


async def test_the_index_is_kept_current_and_repaired(sandbox: LocalSandbox, shop: int) -> None:
    file = sandbox.history.with_name("history-index.db")

    async def indexed(count: int) -> None:
        async with asyncio.timeout(20):
            while True:
                with contextlib.suppress(sqlite3.Error), closing(sqlite3.connect(file)) as raw:
                    if raw.execute("SELECT indexed FROM state").fetchone() == (count,):
                        return
                await asyncio.sleep(0.05)

    _browse(sandbox, shop, "/one")
    file.write_bytes(b"no database" * 1000)
    sandbox.start("index")
    await indexed(1)
    _browse(sandbox, shop, "/two")
    await indexed(2)
    assert (await SandboxBackend(sandbox.open_channel).list_requests(filter_="/two")).total == 1


async def test_everything_goes_through_the_upstream_proxy(
    tmp_path: Path, proxy_program: Path, shop: int
) -> None:
    with (
        running_proxy(tmp_path / "out", proxy_program) as out,
        running_proxy(tmp_path / "in", proxy_program, f"127.0.0.1:{out.port}") as inner,
    ):
        _browse(inner, shop, "/browsed")
        await _say(
            inner, tools.repeat_request, request_id="1", modifications={"params": {"again": "1"}}
        )
        seen = await _say(out, tools.list_requests, sort_order="asc")
        paths = [(entry["request"]["path"], entry["request"]["query"]) for entry in seen["entries"]]
    assert paths == [("/browsed", ""), ("/browsed", "again=1")]


async def test_every_call_does_what_it_is_asked(sandbox: LocalSandbox, shop: int) -> None:
    for number in range(35):
        _browse(sandbox, shop, f"/{'x' * (40 - number)}")
    backend = SandboxBackend(sandbox.open_channel)
    order: Any = {"sort_by": "response_size", "sort_order": "asc"}
    sizes, after = [], None
    while True:
        page = await backend.list_requests(first=10, after=after, **order)
        assert len(page.rows) <= 10
        sizes += [row.response.length for row in page.rows if row.response]
        after = page.end_cursor
        if not page.has_next:
            break
    assert len(sizes) == 35
    assert sizes == sorted(sizes)
    root = f"http://127.0.0.1:{shop}/"
    assert len((await backend.sitemap(parent_id=root, page=2))["entries"]) == 5

    assert await backend.existing_ids(["1", "999", "x"]) == {"1"}
    (raw,) = await backend.list_raw_requests("", first=1)
    assert (raw.id, raw.raw[:5]) == ("35", b"GET /")

    made = await backend.create_scope("a", allowlist=["a.*"])
    changed = await backend.update_scope(made.id, "b", allowlist=["b.*"], denylist=["c.*"])
    assert (changed.name, changed.allowlist, changed.denylist) == ("b", ["b.*"], ["c.*"])
    assert await backend.get_scope(made.id) == changed
    assert await backend.list_scopes() == [changed]
    await backend.delete_scope(made.id)
    assert await backend.get_scope(made.id) is None


@pytest.mark.parametrize(
    ("script", "problem"),
    [("echo no history >&2; exit 1", "The sender failed: no history"), ("sleep 5", "did not end")],
)
async def test_a_sender_that_fails_is_no_answer(
    sandbox: LocalSandbox, monkeypatch: pytest.MonkeyPatch, script: str, problem: str
) -> None:
    broken = sandbox.history.with_name("sender")
    broken.write_text(f"#!/bin/sh\n{script}\n")
    broken.chmod(0o700)
    sandbox.program = broken
    real = sandbox.python
    monkeypatch.setattr(
        sandbox, "python", lambda code, *a: real("proxy_api._SENDER_SECONDS = 0.5; " + code, *a)
    )
    with pytest.raises(ProxyError, match=problem):
        await SandboxBackend(sandbox.open_channel).replay(b"GET /", Target("a", 80, is_tls=False))


async def test_a_request_recorded_in_part_is_not_repeated(sandbox: LocalSandbox, shop: int) -> None:
    """The proxy, the tools and the scripts have to agree on how that is noted."""
    _browse(sandbox, shop, "/upload", body="x" * (10 * 1024 * 1024 + 1))
    backend = SandboxBackend(sandbox.open_channel)
    async with asyncio.timeout(20):  # it is recorded after the client has its answer
        while not await backend.existing_ids(["1"]):
            await asyncio.sleep(0.05)
    refused = await _say(sandbox, tools.repeat_request, request_id="1")
    assert "not complete" in refused["error"]
    said = sandbox.run(
        """
try:
    repeat_request(1)
except Exception as problem:
    print(problem)
"""
    )
    assert "not complete" in said


async def test_stored_secrets_are_filled_in_and_never_shown(
    sandbox: LocalSandbox, shop: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The target gets the value; the agent only ever sees its name."""
    vault = SecretVault()
    value = 'p&ss "w\\ord" ü+/='
    vault.register("alice", value)
    vault.register("token", "tok-123456789")
    monkeypatch.setattr(secrets_vault, "_VAULT", vault)
    _browse(sandbox, shop, "/login", "Content-Type: application/json\r\n", '{"p": "x"}')

    async def say(tool: Any, **arguments: Any) -> str:
        said = str(_masked(json.dumps(await _say(sandbox, tool, **arguments), ensure_ascii=False)))
        assert "tok-123456789" not in said
        assert "p&ss" not in said
        return said

    replay = await say(
        tools.repeat_request,
        request_id="1",
        modifications={
            "headers": {"X-User": "{{secret:token}}"},
            "params": {"t": "{{secret:alice}}"},
            "cookies": {"c": "{{secret:token}}"},
            "body": '{"p": "{{secret:alice}}"}',
        },
    )
    number = json.loads(replay)["request_id"]
    exchange = await SandboxBackend(sandbox.open_channel).get_exchange(number)
    assert exchange is not None
    assert exchange.request_raw is not None
    head, _, body = exchange.request_raw.partition(b"\r\n\r\n")
    assert json.loads(body) == {"p": value}
    assert f"Content-Length: {len(body)}".encode() in head
    assert b"X-User: tok-123456789" in head
    assert b"c=tok-123456789" in head
    said = json.loads((exchange.response_raw or b"").partition(b"\r\n\r\n")[2])
    assert parse_qs(urlsplit(said["path"]).query) == {"t": [value]}
    assert said["user"] == "tok-123456789"

    for part in ("request", "response"):
        assert "{{secret:" in await say(tools.view_request, request_id=number, part=part)
    # Found next to a match, a secret is masked although only a part of it is shown.
    for pattern in ("123456", "X-User: tok", "c="):
        await say(tools.view_request, request_id=number, search_pattern=pattern)
    await say(tools.list_requests)
    await say(tools.view_sitemap_entry, entry_id=f"http://127.0.0.1:{shop}/")
    again = await say(tools.repeat_request, request_id=number)
    assert json.loads(again)["success"] is True


async def test_a_large_upload_is_repeated_whole(sandbox: LocalSandbox, shop: int) -> None:
    body = "x" * 3_000_000
    _browse(sandbox, shop, "/upload", body=body)
    replay = await _say(
        sandbox, tools.repeat_request, request_id="1", modifications={"headers": {"X-User": "b"}}
    )
    assert replay["success"] is True, replay
    sent = await SandboxBackend(sandbox.open_channel).get_exchange(replay["request_id"])
    assert sent is not None
    assert (sent.request_raw or b"").endswith(b"\r\n\r\n" + body.encode())
    assert sent.note is None
