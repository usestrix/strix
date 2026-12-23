"""Keep nuclei in the sandbox away from public callback servers.

By default nuclei makes the target call public interactsh servers, which tells a third
party about the target. Off unless the user names a server with ``STRIX_OAST_SERVER``.
"""

from __future__ import annotations

import json
import logging
import os
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Mapping


logger = logging.getLogger(__name__)

_MARK = "# set by amberowl"
# The shipped file ends without a line break, so the text has to start with one.
_SCRIPT = """\
f="$HOME/.config/nuclei/config.yaml"
mkdir -p "$(dirname "$f")" && touch "$f" || exit 1
grep -qF "$1" "$f" || printf '\\n%s\\n%s\\n' "$1" "$2" >> "$f"
"""


def nuclei_settings(environ: Mapping[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    server = env.get("STRIX_OAST_SERVER", "").strip()
    if not server:
        return "no-interactsh: true"
    lines = [f"interactsh-server: {json.dumps(server)}"]
    if token := env.get("STRIX_OAST_TOKEN", "").strip():
        lines.append(f"interactsh-token: {json.dumps(token)}")
    return "\n".join(lines)


async def configure_nuclei(session: Any) -> None:
    """Write the settings into nuclei's own file, which every call in the sandbox reads."""
    try:
        result = await session.exec(
            "sh", "-c", _SCRIPT, "nuclei", _MARK, nuclei_settings(), shell=False, timeout=30
        )
        if result.ok():
            return
        reason = f"exit code {result.exit_code}"
    except Exception as error:  # noqa: BLE001 - the sandbox client has its own errors
        reason = type(error).__name__
    logger.warning("could not turn off nuclei's public callback servers: %s", reason)
