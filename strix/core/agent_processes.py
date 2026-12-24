"""Tag sandbox processes with the agent that started them, so they can be stopped."""

from __future__ import annotations

import asyncio
import logging
import re
import shlex
from typing import Any


logger = logging.getLogger(__name__)

AGENT_ID_ENV = "STRIX_AGENT_ID"
KEEP_PROCESSES_KEY = "keep_background_processes"

_AGENT_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_POSIX_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh"})
_GRACE_SECONDS = 2
_REAP_TIMEOUT_SECONDS = 20

# Matches the tag as one whole NUL-separated entry of a process's environment.
_REAP_SCRIPT = """\
tag="$1"
tagged() {
  grep -lzxF -- "$tag" /proc/[0-9]*/environ 2>/dev/null | cut -d/ -f3
}
pids=$(tagged)
[ -n "$pids" ] || { echo 0; exit 0; }
kill -TERM $pids 2>/dev/null
sleep "$2"
left=$(tagged)
[ -z "$left" ] || kill -KILL $left 2>/dev/null
echo "$pids" | wc -w
"""


def _valid_agent_id(agent_id: Any) -> bool:
    return isinstance(agent_id, str) and _AGENT_ID_RE.fullmatch(agent_id) is not None


def tag_command(cmd: str, shell: Any, agent_id: Any, *, login: bool = False) -> str:
    """Rerun ``cmd`` in a shell started with ``agent_id`` in its environment.

    An ``export`` inside the shell would not do: ``/proc/<pid>/environ`` keeps
    the environment a process started with, so the shell itself would be missed.
    """
    if not _valid_agent_id(agent_id) or not isinstance(shell, str):
        return cmd
    if shell.rsplit("/", 1)[-1] not in _POSIX_SHELLS:
        return cmd
    flag = "-lc" if login else "-c"
    return f"exec env {AGENT_ID_ENV}={agent_id} {shlex.quote(shell)} {flag} {shlex.quote(cmd)}"


async def reap_agent_processes(session: Any, agent_id: Any) -> int | None:
    """Stop the processes tagged with ``agent_id``; never raises.

    Returns how many were signalled, or ``None`` when the sandbox could not be asked.
    """
    if session is None or not _valid_agent_id(agent_id):
        return None
    try:
        result = await asyncio.wait_for(
            session.exec(
                "sh",
                "-c",
                _REAP_SCRIPT,
                "reap",
                f"{AGENT_ID_ENV}={agent_id}",
                str(_GRACE_SECONDS),
                shell=False,
                timeout=_REAP_TIMEOUT_SECONDS,
            ),
            timeout=_REAP_TIMEOUT_SECONDS + 5,
        )
        count = int(result.stdout.decode().strip() or 0) if result.ok() else None
    except Exception:  # noqa: BLE001 - cleanup must not break agent termination.
        logger.warning("could not stop sandbox processes of agent %s", agent_id, exc_info=True)
        return None
    if count:
        logger.info("stopped %d sandbox process(es) left by agent %s", count, agent_id)
    return count
