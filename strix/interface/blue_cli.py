"""Summarize saved Caddy access logs for local defensive triage."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

from strix.interface.terminal_text import sanitize_terminal_text


def _access_event(line: bytes) -> tuple[int, str] | None:
    try:
        event = json.loads(line)
    except (ValueError, RecursionError):
        return None

    if not isinstance(event, dict) or not isinstance(request := event.get("request"), dict):
        return None

    status = event.get("status")
    peer = request.get("remote_ip")
    if not isinstance(status, int) or not 100 <= status <= 599:
        return None
    if not isinstance(peer, str) or "%" in peer:
        return None

    try:
        return status, str(ip_address(peer))
    except ValueError:
        return None


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("threshold must be at least 1")
    return number


def run_blue(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="strix blue",
        description="Triage saved Caddy JSON access logs locally.",
    )
    parser.add_argument("log", type=Path, help="Path to a newline-delimited Caddy access log")
    parser.add_argument(
        "--threshold",
        type=_positive_int,
        default=5,
        help="Minimum combined HTTP 401 and 403 responses per peer IP (default: 5)",
    )
    parser.add_argument("--json", action="store_true", help="Print the summary as JSON")
    args = parser.parse_args(argv)

    status_counts: Counter[int] = Counter()
    denials: Counter[str] = Counter()
    skipped = 0
    try:
        with args.log.open("rb") as log:
            for line in log:
                if not line.strip():
                    continue
                event = _access_event(line)
                if event is None:
                    skipped += 1
                    continue
                status, peer = event
                status_counts[status] += 1
                if status in {401, 403}:
                    denials[peer] += 1
    except OSError as exc:
        sys.stderr.write(f"Could not read access log: {sanitize_terminal_text(exc)}\n")
        return 1

    analyzed = status_counts.total()
    counts = dict(sorted(status_counts.items()))
    alerts = [
        {"peer_ip": peer, "denied_responses": count}
        for peer, count in sorted(denials.items(), key=lambda item: (-item[1], item[0]))
        if count >= args.threshold
    ]
    if args.json:
        summary = {
            "analyzed": analyzed,
            "skipped": skipped,
            "status_counts": counts,
            "denial_threshold": args.threshold,
            "repeated_denials": alerts,
        }
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    else:
        sys.stdout.write(f"Access records analyzed: {analyzed}\nSkipped records: {skipped}\n")
        for status, count in counts.items():
            sys.stdout.write(f"HTTP {status}: {count}\n")
        sys.stdout.write(f"Peers with at least {args.threshold} HTTP 401 or 403 responses:\n")
        for alert in alerts:
            sys.stdout.write(f"  {alert['peer_ip']}: {alert['denied_responses']}\n")
        if not alerts:
            sys.stdout.write("  None\n")
    return 0
