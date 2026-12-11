"""CI verdict for a completed cloud container scan."""

from __future__ import annotations

import os
from typing import Any, cast

import strix.interface.cloud.http as http  # noqa: PLR0402
from strix.interface.finding_gate import findings_fail_build


def _fields(value: object) -> dict[str, Any]:
    return cast("dict[str, Any]", value) if isinstance(value, dict) else {}


def check_gate_scopes(path: str, *, token: str | None) -> None:
    if token or os.environ.get("STRIX_API_TOKEN"):
        probes: tuple[tuple[str, dict[str, Any] | None, str], ...] = (
            (
                "/vulnerabilities",
                {"finding_type": "dependency", "limit": 1},
                "vulnerabilities:read and dependencies:read",
            ),
            ("/scans", {"limit": 1}, "scans:read"),
            (path, None, "containers:read"),
        )
        for read_path, query, required_scopes in probes:
            response = http.request("GET", read_path, query=query, token=token)
            if response.status_code == 403:
                raise http.CloudError(
                    f"The container scan gate requires these scopes: {required_scopes}.",
                    exit_code=http.EXIT_AUTH,
                )
            http.check(response)
        return

    session = _fields(http.check(http.request("GET", "/cli/session", token=token)))
    scopes = session.get("scopes")
    required = ("scans:read", "containers:read", "dependencies:read")
    missing = [scope for scope in required if not isinstance(scopes, list) or scope not in scopes]
    if missing:
        raise http.CloudError(
            "the container scan gate requires these missing scopes: " + ", ".join(missing),
            exit_code=http.EXIT_AUTH,
        )


def scan_verdict(
    result: object, scan_id: str, path: str, *, fail_on: str, token: str | None
) -> int:
    scan = _fields(result)
    if scan.get("status") != "completed":
        raise http.CloudError(f"container scan {scan_id} did not complete successfully.")

    history = _fields(http.check(http.request("GET", path, token=token)))
    snapshots = history.get("scans")
    snapshot = (
        next(
            (
                item
                for item in map(_fields, cast("list[object]", snapshots))
                if item.get("agent_scan_id") == scan_id
            ),
            None,
        )
        if isinstance(snapshots, list)
        else None
    )
    if (
        snapshot is None
        or snapshot.get("status") != "completed"
        or snapshot.get("inventory_complete") is not True
        or "stop_reason" not in snapshot
        or snapshot["stop_reason"] is not None
        or scan.get("status_detail_code") == "budget_near_limit"
    ):
        raise http.CloudError(f"container scan {scan_id} is incomplete or could not be verified.")

    findings = scan.get("vulnerabilities")
    if not isinstance(findings, list) or any(
        not isinstance(item, dict) for item in cast("list[object]", findings)
    ):
        raise http.CloudError(f"container scan {scan_id} did not return a valid findings list.")
    return (
        http.EXIT_FINDINGS
        if findings_fail_build(cast("list[dict[str, Any]]", findings), fail_on)
        else http.EXIT_OK
    )
