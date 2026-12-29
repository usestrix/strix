"""The headless report display must not let target-controlled bytes operate the terminal."""

from __future__ import annotations

from strix.interface.utils import format_vulnerability_report


def _has_raw_control(value: str) -> bool:
    return any(ord(ch) < 32 and ch not in "\n\t" for ch in value)


def test_format_vulnerability_report_neutralises_control_bytes() -> None:
    # OSC title change, clipboard-ish OSC and a clear-screen CSI, as a hostile
    # target might return and the agent might quote into a finding.
    evil = "ok\x1b]0;pwned\x07then\x1b[2J"
    report = {
        "title": evil,
        "severity": "high",
        "target": "http://target/\x07",
        "endpoint": "/a\x1bb",
        "method": "GET\x07",
        "cve": "CVE-1\x1b",
        "description": evil,
        "impact": evil,
        "technical_analysis": evil,
        "poc_description": evil,
        "poc_script_code": evil,
        "remediation_steps": evil,
        "code_locations": [
            {
                "file": "src/a\x1bb.py",
                "start_line": 1,
                "label": "near\x07here",
                "snippet": evil,
                "fix_before": evil,
                "fix_after": evil,
            }
        ],
    }

    plain = format_vulnerability_report(report).plain

    assert not _has_raw_control(plain), repr(plain)
    # The control bytes survive as their visible escaped form, not as live bytes.
    assert "\\x1b" in plain
    assert "\\x07" in plain
