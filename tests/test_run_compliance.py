"""Synthetic, offline regression checks for the aggregate-only audit."""

import contextlib
import hashlib
import io
import json
import runpy
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "audit_run_compliance.py"
MODULE = runpy.run_path(str(SCRIPT))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestRunCompliance(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.run_file = base / "run.json"
        self.run_file.write_text(
            json.dumps(
                {
                    "run_id": "private-run",
                    "status": "completed",
                    "instruction": "private-content",
                    "llm_usage": {"requests": 15},
                    "scope_mode": "declared",
                }
            )
        )
        self.policy = base / "policy.json"
        self.policy.write_text(
            json.dumps(
                {
                    "version": 1,
                    "scope_revision": "s1",
                    "headers_revision": "h2",
                    "max_requests": 10,
                    "max_peak_1s": 2,
                }
            )
        )
        self.summary = base / "summary.json"
        self.data = {
            "version": 1,
            "run_sha256": digest(self.run_file),
            "policy_sha256": digest(self.policy),
            "complete": True,
            "http_requests": 10,
            "peak_1s": 2,
            "scope_checked": 10,
            "out_of_scope": 0,
            "headers_checked": 10,
            "header_failures": 0,
        }

    def invoke(self, expected: int, *, files: bool = True) -> dict:
        argv = [str(SCRIPT), str(self.run_file)]
        if files:
            argv.extend(["--policy", str(self.policy), "--summary", str(self.summary)])
        output = io.StringIO()
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(output):
            self.assertEqual(MODULE["main"](), expected)
        self.assertNotIn("private", output.getvalue())
        return json.loads(output.getvalue())

    def check_summary(self, expected: int, **changes: object) -> dict:
        self.summary.write_text(json.dumps({**self.data, **changes}))
        return self.invoke(expected)

    def test_usage_is_not_http(self) -> None:
        result = self.invoke(2, files=False)
        self.assertEqual(result["llm_requests"], 15)
        self.assertIsNone(result["observed_http_requests"])
        self.assertEqual(set(result["checks"].values()), {"unknown"})
        result = MODULE["audit"](self.run_file, self.policy, None)
        self.assertEqual(result["reason"], "missing_http_summary")

    def test_limits_are_inclusive_and_files_are_read_only(self) -> None:
        self.summary.write_text(json.dumps(self.data))
        paths = [self.run_file, self.policy, self.summary]
        before = list(map(digest, paths))
        result = self.invoke(0)
        self.assertEqual(result["observed_http_requests"], 10)
        self.assertEqual(result["source_authenticity"], "unverified")
        self.assertEqual(list(map(digest, paths)), before)

    def test_violations_survive_partial_coverage(self) -> None:
        for field, violation in (
            ("scope", {"out_of_scope": 1}),
            ("required_headers", {"header_failures": 1}),
            ("total_requests", {"http_requests": 11}),
            ("peak_1s", {"peak_1s": 3}),
        ):
            with self.subTest(field=field):
                checks = self.check_summary(1, complete=False, **violation)["checks"]
                self.assertEqual(checks[field], "violation")
                self.assertEqual(list(checks.values()).count("unknown"), 3)

    def test_partial_checks(self) -> None:
        checks = self.check_summary(2, headers_checked=9)["checks"]
        self.assertEqual(checks["scope"], "within_reported_limits")
        self.assertEqual(checks["required_headers"], "unknown")
        self.assertEqual(self.check_summary(2, scope_checked=0)["checks"]["scope"], "unknown")

    def test_no_traffic_does_not_prove_headers_or_scope(self) -> None:
        result = self.check_summary(
            2, http_requests=0, peak_1s=0, scope_checked=0, headers_checked=0
        )
        self.assertEqual(result["checks"]["required_headers"], "unknown")
        self.assertEqual(result["checks"]["scope"], "unknown")

    def test_invalid_or_contradictory_summary(self) -> None:
        for change in (
            {"scope_checked": 11},
            {"peak_1s": -1},
            {"peak_1s": 11},
            {"header_failures": 11},
            {"complete": 1},
            {"http_requests": True},
            {"version": 4},
            {"unexpected": "private"},
        ):
            result = self.check_summary(2, **change)
            self.assertEqual(result["reason"], "invalid_or_unreadable_input")

    def test_mismatch_discards_counters(self) -> None:
        for field in ("policy_sha256", "run_sha256"):
            result = self.check_summary(2, **{field: "0" * 64})
            self.assertEqual(result["reason"], "snapshot_mismatch")
            self.assertIsNone(result["observed_http_requests"])

    def test_unfinished_run(self) -> None:
        self.run_file.write_text('{"run_id":"private","status":"running"}')
        result = self.check_summary(2, run_sha256=digest(self.run_file))
        self.assertEqual(set(result["checks"].values()), {"unknown"})

    def test_reject_duplicate_keys_and_invalid_documents(self) -> None:
        for text in ('{"version":1,"version":1}', '{"version":NaN}', "private", "[]"):
            self.summary.write_text(text)
            self.assertEqual(self.invoke(2)["reason"], "invalid_or_unreadable_input")

    def test_policy_limits(self) -> None:
        for value in (True, -1, 1.5, None):
            data = json.loads(self.policy.read_text())
            data["max_requests"] = value
            self.policy.write_text(json.dumps(data))
            result = self.check_summary(2, policy_sha256=digest(self.policy))
            self.assertEqual(result["reason"], "invalid_or_unreadable_input")


if __name__ == "__main__":
    unittest.main()
