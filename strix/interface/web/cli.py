"""Options of ``strix gui``; everything else on the line is a normal scan flag."""

from __future__ import annotations

import argparse
from dataclasses import dataclass

from strix.interface.branding import command


@dataclass(frozen=True)
class GuiOptions:
    port: int
    open_browser: bool
    scan_argv: list[str]
    # Shown in the native window instead of the browser.
    window: bool = False


def _port(value: str) -> int:
    port = int(value)
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be between 0 and 65535")
    return port


def parse_gui_options(argv: list[str], *, window: bool = False) -> GuiOptions:
    parser = argparse.ArgumentParser(
        prog=f"{command()} {'app' if window else 'gui'}",
        usage=f"%(prog)s [-t TARGET] [--port PORT]{'' if window else ' [--no-open]'} [scan flags]",
        description="Run a scan and answer its approvals in a window of its own (preview). "
        "Closing the window stops the scan and quits."
        if window
        else "Run a scan and follow it in a local web GUI (preview). "
        "Without a target, the page asks for everything first.",
        epilog="All scan flags work here, except -n.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--port",
        type=_port,
        default=0,
        help="Port on 127.0.0.1 (default: a free one).",
    )
    if not window:
        parser.add_argument(
            "--no-open", action="store_true", help="Do not open the browser automatically."
        )
    options, scan_argv = parser.parse_known_args(argv)
    return GuiOptions(
        port=options.port,
        open_browser=window or not options.no_open,
        scan_argv=scan_argv,
        window=window,
    )
