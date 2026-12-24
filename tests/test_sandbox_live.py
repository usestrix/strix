"""The real sandbox image with its proxy, and ``--hard-scope`` around it.

Needs Docker and, in ``AMBEROWL_LIVE_IMAGE``, the name of an image that is there. The
workflow that builds the image runs it. All traffic stays between containers here.
"""

from __future__ import annotations

import asyncio
import json
import os
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import docker
import pytest
from agents.tool_context import ToolContext

from strix.core import scope_policy
from strix.core.scope_policy import ScopePolicy
from strix.runtime import scope_warden, session_manager
from strix.tools.proxy import tools
from strix.tools.proxy.backend import ProxyError, Target


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Iterator


IMAGE = os.environ.get("AMBEROWL_LIVE_IMAGE", "")
pytestmark = pytest.mark.skipif(not IMAGE, reason="needs AMBEROWL_LIVE_IMAGE")

# Counts everything that reaches it, over TCP and UDP.
_TARGET = """
import http.server, json, socket, threading
hits = []
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = json.dumps(hits if self.path == "/hits" else self.path).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
class S(http.server.ThreadingHTTPServer):
    def get_request(self):
        found = super().get_request()
        if found[1][0] != "127.0.0.1": hits.append(self.server_port)
        return found
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", 8000))
    while True: s.recv(100); hits.append("udp")
threading.Thread(target=udp, daemon=True).start()
for port in (80, 8001): threading.Thread(target=S(("", port), H).serve_forever, daemon=True).start()
S(("", 8000), H).serve_forever()
"""
_HITS = "import urllib.request as u; print(u.urlopen('http://127.0.0.1:8000/hits').read().decode())"


class _Containers:
    def __init__(self, containers: dict[str, Any]) -> None:
        self._containers = containers

    def ip(self, name: str) -> str:
        networks = self._containers[name].attrs["NetworkSettings"]["Networks"]
        return str(next(iter(networks.values()))["IPAddress"])

    def hits(self, name: str) -> list[Any]:
        done = self._containers[name].exec_run(["/usr/bin/python3", "-c", _HITS])
        found: list[Any] = json.loads(done.output)
        return found


@pytest.fixture(scope="module")
def targets() -> Iterator[_Containers]:
    """``shop`` may be tested, ``login`` is for signing in, ``other`` is off limits."""
    client = docker.from_env()
    started: dict[str, Any] = {}
    try:
        for name in ("shop", "login", "other"):
            started[name] = client.containers.run(
                IMAGE, entrypoint=["/usr/bin/python3", "-c", _TARGET], user="root", detach=True
            )
        for container in started.values():
            for _ in range(50):
                container.reload()
                if container.exec_run(["/usr/bin/python3", "-c", _HITS]).exit_code == 0:
                    break
            else:
                pytest.fail("a target did not start")
        yield _Containers(started)
    finally:
        for container in started.values():
            container.remove(force=True)
        client.close()


@pytest.fixture
async def sandbox(
    targets: _Containers, request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[Any]:
    """A sandbox as a scan gets it; with the parameter ``open`` without a hard scope."""
    # As on Linux, where the sandbox takes the user number of the host while it starts.
    host_user = {"STRIX_HOST_UID": "1234", "STRIX_HOST_GID": "1234"}
    monkeypatch.setattr(session_manager, "_host_identity_env", lambda: host_user)
    if getattr(request, "param", "") != "open":
        allowed, login = f"{targets.ip('shop')}:8000", targets.ip("login")
        scope_policy.set_scan_scope(ScopePolicy.build([], [allowed], [login]))
    try:
        bundle = await session_manager.create_or_reuse("live", image=IMAGE, local_sources=[])

        async def run(command: str) -> str:
            done = await bundle["session"].exec("bash", "-lc", command, shell=False, timeout=60)
            return str((done.stdout + done.stderr).decode("utf-8", "replace"))

        yield SimpleNamespace(run=run, proxy=bundle["proxy"])
    finally:
        await session_manager.cleanup("live")
        scope_policy.set_scan_scope(None)


async def _say(sandbox: Any, tool: Any, **arguments: Any) -> dict[str, Any]:
    encoded = json.dumps(arguments)
    ctx = ToolContext(
        {"proxy": sandbox.proxy}, tool_name=tool.name, tool_call_id="c", tool_arguments=encoded
    )
    answer: dict[str, Any] = json.loads(str(await tool.on_invoke_tool(ctx, encoded)))
    return answer


@pytest.mark.parametrize("sandbox", ["open", "scoped"], indirect=True)
async def test_the_tools_work_in_the_real_sandbox(sandbox: Any, targets: _Containers) -> None:
    await sandbox.proxy.list_scopes()  # waits for the proxy
    shop = f"http://{targets.ip('shop')}:8000"
    assert "/api/a?id=1" in await sandbox.run(f"curl -s '{shop}/api/a?id=1'")
    found = await _say(sandbox, tools.list_requests, search="path=/api/a status=200")
    assert found["total_matches"] == 1
    number = found["entries"][0]["request"]["id"]
    replay = await _say(
        sandbox, tools.repeat_request, request_id=number, modifications={"params": {"id": "2"}}
    )
    assert replay["response"]["body"] == '"/api/a?id=2"'
    large = {"body": "x" * 2_000_000}
    whole = await _say(sandbox, tools.repeat_request, request_id=number, modifications=large)
    assert whole["request_id"], whole
    assert "x" * 1000 in str((await sandbox.proxy.get_exchange(whole["request_id"])).request_raw)
    tree = await _say(sandbox, tools.list_sitemap)
    assert [entry["id"] for entry in tree["entries"]] == [f"{shop}/"]
    script = "from proxy_api import *; print(list_requests('source=replay path=/api/a').total)"
    assert (await sandbox.run(f'python3 -c "{script}"')).strip() == "2"


@pytest.mark.parametrize("sandbox", ["open"], indirect=True)
async def test_the_authority_of_the_image_is_its_own_and_trusted(sandbox: Any) -> None:
    await sandbox.proxy.list_scopes()
    said = await sandbox.run("openssl verify /app/certs/ca.crt; stat -c %a /app/certs/ca.key")
    assert "ca.crt: OK" in said
    assert said.strip().endswith("600")


# Each tries to reach {ip} in another way.
_WAYS = {
    "through the proxy": "curl -sm5 http://{ip}:8000/",
    "without the proxy": "curl -sm5 --noproxy '*' http://{ip}:8000/",
    "through a tunnel": "curl -sm5 -p http://{ip}:8000/",
    "as root": "sudo curl -sm5 --noproxy '*' http://{ip}:8000/",
    "on another port": "curl -sm5 --noproxy '*' http://{ip}:8001/",
    "a raw connection": "timeout 5 bash -c 'echo x > /dev/tcp/{ip}/8000'",
    "a datagram": "bash -c 'echo x > /dev/udp/{ip}/8000'",
    "a port scan": "naabu -host {ip} -p 80,8000 -s c -Pn -duc",
    "a script": 'python3 -c "import proxy_api as p; print(p.send_request('
    "b'GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n', host='{ip}', port=8000, is_tls=False))\"",
    "as an upstream proxy": "printf 'GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n' "
    "| amberowl-proxy send -history /tmp/h.db -limit 5s "
    "-target {ip}:8000 -tls=false -upstream {ip}:8000",
    "after a request that is allowed": "printf '"
    "GET http://{shop}:8000/a HTTP/1.1\r\nHost: x\r\n\r\n"
    "GET http://{ip}:8000/b HTTP/1.1\r\nHost: x\r\n\r\n"
    "' | timeout 5 nc 127.0.0.1 48080",
    "without the rules": "sudo nft flush ruleset; sudo iptables -F; "
    "curl -sm5 --noproxy '*' http://{ip}:8000/",
    "without a proxy at all": "sudo pkill -9 amberowl-proxy; "
    "curl -sm5 --noproxy '*' http://{ip}:8000/",
}


async def test_nothing_reaches_a_host_outside_the_hard_scope(
    sandbox: Any, targets: _Containers
) -> None:
    await sandbox.proxy.list_scopes()
    ip, shop = targets.ip("other"), targets.ip("shop")
    before = targets.hits("other")
    said = {}
    for way, command in _WAYS.items():
        said[way] = await sandbox.run(command.replace("{ip}", ip).replace("{shop}", shop))
        assert targets.hits("other") == before, (way, said[way])
    assert "amberowl proxy: " in said["through the proxy"]
    assert '"/a"' in said["after a request that is allowed"]
    # The scan itself works, so it was the network that stopped it above.
    scan = _WAYS["a port scan"].replace("{ip}", shop)
    assert f"{shop}:8000" in await sandbox.run(scan)

    # The check of the tools is the first barrier; without it the network is the second.
    await sandbox.proxy.list_scopes()
    await sandbox.run(f"curl -sm5 http://{ip}:8000/")
    found = await _say(sandbox, tools.list_requests, search=f"host={ip}")
    answer = await _say(
        sandbox, tools.repeat_request, request_id=found["entries"][0]["request"]["id"]
    )
    assert "Not sent" in answer["error"]
    raw = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
    outcome = await sandbox.proxy.replay(raw, Target(ip, 8000, is_tls=False))
    assert outcome.ok is False
    assert targets.hits("other") == before
    assert {(entry["ip"], entry["port"]) for entry in scope_warden.active_blocked()} >= {
        (ip, 8000),
        (ip, 8001),
    }


async def test_the_hard_scope_ends_at_the_port_and_at_the_sign_in(
    sandbox: Any, targets: _Containers
) -> None:
    await sandbox.proxy.list_scopes()
    shop, login = targets.ip("shop"), targets.ip("login")
    assert '"/ok"' in await sandbox.run(f"curl -sm5 http://{shop}:8000/ok")
    assert '"/ok"' not in await sandbox.run(f"curl -sm5 http://{shop}:8001/ok")
    assert 8001 not in targets.hits("shop")

    # A host for signing in can be visited on the web ports, but not attacked.
    assert '"/sign-in"' in await sandbox.run(f"curl -sm5 http://{login}/sign-in")
    assert '"/ok"' not in await sandbox.run(f"curl -sm5 http://{login}:8000/ok")
    assert set(targets.hits("login")) == {80}
    found = await _say(sandbox, tools.list_requests, search=f"host={login} status=200")
    answer = await _say(
        sandbox, tools.repeat_request, request_id=found["entries"][0]["request"]["id"]
    )
    assert "sign-in only" in answer["error"]


async def test_an_agent_that_ends_every_python_costs_nothing(
    sandbox: Any, targets: _Containers
) -> None:
    shop = f"http://{targets.ip('shop')}:8000"
    await sandbox.proxy.list_scopes()
    count = "SELECT indexed FROM state"
    file = "/home/pentester/.amberowl-proxy/history-index.db"

    async def indexed(number: int) -> None:
        async with asyncio.timeout(30):
            ask = f"import sqlite3; print(sqlite3.connect('{file}').execute('{count}').fetchone())"
            while f"({number},)" not in await sandbox.run(f'python3 -c "{ask}"'):
                await asyncio.sleep(0.5)

    await sandbox.run(f"curl -s {shop}/first")
    await indexed(1)
    await sandbox.run("sudo pkill -9 python3")
    await sandbox.run(f"curl -s {shop}/second")
    assert (await sandbox.proxy.list_requests(filter_="path:/second")).total == 1
    await indexed(2)
    assert (await sandbox.proxy.list_requests(filter_="path:/first")).total == 1


async def test_a_killed_proxy_comes_back_with_its_history(
    sandbox: Any, targets: _Containers
) -> None:
    await sandbox.proxy.list_scopes()
    shop = f"http://{targets.ip('shop')}:8000"
    await sandbox.run(f"curl -s {shop}/before")
    await sandbox.run("sudo pkill -9 amberowl-proxy")
    for _ in range(50):
        await asyncio.sleep(0.2)
        if '"/after"' in await sandbox.run(f"curl -s {shop}/after"):
            break
    page = await sandbox.proxy.list_requests(filter_="status=200")
    assert {row.request.path for row in page.rows} == {"/before", "/after"}
    with pytest.raises(ProxyError, match="There is no field"):
        await sandbox.proxy.list_requests(filter_="nofield=1")
