"""The small HTTP client the fixed checks run inside the sandbox.

It only fetches: everything is judged on the host, by functions that need no network.
Requests go straight to the target, so the proxy history keeps the agents' traffic
only. With an upstream proxy they go through the proxy in the sandbox, which knows the way out.
"""

from __future__ import annotations

from typing import Any


PROBE_SANDBOX_PATH = "/workspace/.strix/checks/probe.py"

_PROBE = '''\
"""Fetch the requests given as JSON in argv[1]; print one JSON answer per request.

A request with "save" writes its body, a script, to that file. The answer has only what
the script says about its source map.
"""
import http.client
import json
import os
import re
import ssl
import sys
import time
from urllib.parse import urljoin, urlsplit

JOB = json.loads(sys.argv[1])
LIMIT = 65536


def origin(url):
    parts = urlsplit(url)
    return parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


def context():
    # The certificate and old protocols are findings of their own, not a reason to stop.
    ctx = ssl._create_unverified_context()
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    return ctx


def fetch(url, request):
    limit, data = request.get("limit", LIMIT), request.get("json")
    headers = {"User-Agent": JOB["agent"], "Accept": "*/*", **(request.get("headers") or {})}
    if data is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    scheme, host, port = origin(url)
    parts = urlsplit(url)
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    proxy = JOB.get("proxy")
    where = tuple(proxy) if proxy else (host, port)
    if scheme == "https":
        conn = http.client.HTTPSConnection(*where, timeout=10, context=context())
        if proxy:
            conn.set_tunnel(host, port)
    else:
        conn = http.client.HTTPConnection(*where, timeout=10)
        if proxy:
            path = url
    try:
        conn.request("GET" if data is None else "POST", path, body=data, headers=headers)
        reply = conn.getresponse()
        # The socket timeout starts again with every byte, so a slow body needs its own end.
        body, whole, end = b"", False, time.monotonic() + 10
        while len(body) < limit and time.monotonic() < end:
            part = reply.read1(limit - len(body))
            if not part:
                # Closed before the announced length: a part is missing.
                whole = not reply.length
                break
            body += part
        answer = {"url": url, "status": reply.status, "headers": reply.getheaders()}
        if name := request.get("save"):
            os.makedirs(os.path.dirname(name), exist_ok=True)
            with open(name, "wb") as file:
                file.write(body)
            named = re.findall(rb"[#@] *sourceMappingURL=([^ <>\\x22'\\\\\\s]{1,3000})", body)
            answer["map"] = named[-1].decode("utf-8", "replace") if named else ""
            body = b""
        return {**answer, "body": body.decode("utf-8", "replace"), "whole": whole}
    finally:
        conn.close()


def run(request):
    url, hops = request["url"], []
    for _ in range(6):
        time.sleep(JOB["delay"])
        answer = fetch(url, request)
        location = dict((k.lower(), v) for k, v in answer["headers"]).get("location")
        if not request.get("follow") or not 300 <= answer["status"] < 400 or not location:
            break
        following = urljoin(url, location)
        if origin(following) != origin(url):
            break
        hops.append(answer["headers"])
        url = following
    return {**answer, "hops": hops}


answers, blocked = [], ""
for request in JOB["requests"]:
    if blocked:
        answers.append({"error": blocked})
        continue
    try:
        answer = run(request)
        if answer["status"] in (429, 503):
            blocked = "the target answered %d" % answer["status"]
            answer = {"error": blocked}
    except Exception as exc:
        answer = {"error": type(exc).__name__}
    answers.append(answer)
print(json.dumps(answers))
'''


def probe_sandbox_files() -> list[dict[str, Any]]:
    """The ``extra_files`` entry that puts the client into the sandbox."""
    return [{"workspace_path": PROBE_SANDBOX_PATH, "content": _PROBE.encode("utf-8")}]
