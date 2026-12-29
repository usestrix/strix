from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING

import pytest

from strix.interface.blue_cli import run_blue
from strix.interface.main import main


if TYPE_CHECKING:
    from pathlib import Path


def test_blue_cli_summarizes_caddy_records(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    log = tmp_path / "access.jsonl"
    records = [
        {"status": 401, "request": {"remote_ip": "2001:db8::1", "uri": "/private?secret=x"}},
        {"status": 403, "request": {"remote_ip": "2001:0db8:0:0:0:0:0:1"}},
        {"status": 403, "request": {"remote_ip": "192.0.2.1"}},
        {"status": 200, "request": {"remote_ip": "192.0.2.1"}},
        {"status": 401, "request": {"remote_ip": "unknown"}},
    ]
    log.write_bytes("\n".join(map(json.dumps, records)).encode() + b"\n\xff\n\n")
    monkeypatch.setattr(sys, "argv", ["strix", "blue", str(log), "--threshold", "2", "--json"])

    with pytest.raises(SystemExit) as exit_info:
        main()

    assert exit_info.value.code == 0
    captured = capsys.readouterr()
    assert "secret" not in captured.out
    assert json.loads(captured.out) == {
        "analyzed": 4,
        "skipped": 2,
        "status_counts": {"200": 1, "401": 1, "403": 2},
        "denial_threshold": 2,
        "repeated_denials": [{"peer_ip": "2001:db8::1", "denied_responses": 2}],
    }


def test_blue_cli_missing_input(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run_blue([str(tmp_path / "missing.jsonl"), "--json"]) == 1
    captured = capsys.readouterr()
    assert not captured.out
    assert "Could not read access log" in captured.err
