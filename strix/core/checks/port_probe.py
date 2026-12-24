"""The port scan of the fixed checks: a helper that makes plain TCP connections (ADR-0043).

It runs inside the sandbox, with the standard library only, and says of every port whether
the connection was accepted, refused or not answered. It sends no data. What a service says
by itself is read on the same connection, so that costs the target nothing more.
"""

from __future__ import annotations

from typing import Any

from strix.core.checks.common_ports import COMMON


PORT_PROBE_PATH = "/workspace/.strix/checks/port_probe.py"
# The most common ports for scans of the agents, for example naabu -pf.
PORT_LIST_PATH = "/workspace/.strix/checks/ports-{count}.txt"
# One letter per port in the order asked.
OPEN_MARK, CLOSED_MARK, SILENT_MARK = "o", "c", "s"

_PROBE = '''\
"""usage: port_probe.py ADDRESS PORTS RATE PARALLEL ATTEMPTS GREETINGS

PORTS is like 22,80 or 1-1024. Prints JSON, and only if every port has a result.
"""
import asyncio
import errno
import json
import re
import socket
import sys

ADDRESS = sys.argv[1]
PORTS = []
for part in sys.argv[2].split(","):
    first, _, last = part.partition("-")
    PORTS += range(int(first), int(last or first) + 1)
PAUSE = 1 / float(sys.argv[3])
PARALLEL, ATTEMPTS, GREETINGS = map(int, sys.argv[4:])
FAMILY = socket.AF_INET6 if ":" in ADDRESS else socket.AF_INET
# Less than the second after which the kernel repeats the first packet by itself: so every
# packet that asks for a connection counts for the rate.
WAIT = 0.9
GREETING_WAIT = 2
OPEN, CLOSED, SILENT = "o", "c", "s"
# A router or a firewall says no: not the answer of a closed port.
UNREACHED = {
    errno.EACCES,
    errno.EPERM,
    errno.ECONNABORTED,
    errno.ECONNRESET,
    errno.EHOSTDOWN,
    errno.EHOSTUNREACH,
    errno.ENETUNREACH,
    errno.ENOPROTOOPT,
    errno.ETIMEDOUT,
}


async def greeting(connection):
    """The first readable words of a service that speaks first, like SSH or a mail server."""
    loop = asyncio.get_running_loop()
    try:
        data = await asyncio.wait_for(loop.sock_recv(connection, 300), GREETING_WAIT)
    except OSError:
        return ""
    words = re.search(rb"[ -~]{4,}", data)
    return words[0].decode("ascii")[:100] if words else ""


async def ask(port, greetings):
    with socket.socket(FAMILY, socket.SOCK_STREAM) as connection:
        connection.setblocking(False)
        connect = asyncio.get_running_loop().sock_connect(connection, (ADDRESS, port))
        try:
            await asyncio.wait_for(connect, WAIT)
        except ConnectionRefusedError:
            return CLOSED
        except TimeoutError:
            return SILENT
        except OSError as error:
            if error.errno in UNREACHED:
                return SILENT
            # Something is wrong here, like too many open files. That says nothing about the port.
            raise
        if len(greetings) < GREETINGS:
            greetings[port] = ""
            greetings[port] = await greeting(connection)
        return OPEN


async def main():
    loop = asyncio.get_running_loop()
    states, greetings = {}, {}
    free = asyncio.Semaphore(PARALLEL)
    # Another run may have ended just now.
    due = loop.time() + PAUSE

    async def one(port):
        try:
            states[port] = await ask(port, greetings)
        finally:
            free.release()

    for _ in range(ATTEMPTS):
        # The silent ones again, after all others: the target may have been busy.
        async with asyncio.TaskGroup() as tasks:
            for port in [port for port in PORTS if states.get(port, SILENT) == SILENT]:
                await free.acquire()
                # Never catches up on lost time, which would be faster than allowed.
                due = max(due, loop.time())
                await asyncio.sleep(due - loop.time())
                due = max(due, loop.time()) + PAUSE
                tasks.create_task(one(port))
    said = {port: text for port, text in greetings.items() if text}
    print(json.dumps({"states": "".join(states[port] for port in PORTS), "greetings": said}))


asyncio.run(main())
'''


def port_probe_files() -> list[dict[str, Any]]:
    """The helper and the lists of common ports as entries for the sandbox."""
    lists = [
        {
            "workspace_path": PORT_LIST_PATH.format(count=count),
            "content": ",".join(map(str, ports)).encode(),
        }
        for count, ports in COMMON.items()
    ]
    return [{"workspace_path": PORT_PROBE_PATH, "content": _PROBE.encode("utf-8")}, *lists]
