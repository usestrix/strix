"""Started by ``amberowl app``, which hands over the port and the token through a pipe."""

from __future__ import annotations

import os
import sys

from strix.app.link import read_start


def _read_line() -> str:
    """Unbuffered, because the pipe is watched afterwards."""
    line = b""
    while not line.endswith(b"\n") and (piece := os.read(0, 1)):
        line += piece
    return line.decode()


def main() -> int:
    if sys.argv[1:] == ["--check"]:
        from strix.app.window import check  # noqa: PLC0415 - Qt loads slowly and can abort

        return check()
    try:
        port, token = read_start(_read_line())
    except (KeyError, ValueError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    from strix.app.window import show  # noqa: PLC0415

    return show(port, token)


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    # Threads still wait for the pipe and the scan. Nothing here has to be saved.
    os._exit(code)
