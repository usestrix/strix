"""CI verdict for a completed cloud container scan."""

from __future__ import annotations

import os
import re
from contextlib import suppress
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import quote

import strix.interface.cloud.http as http  # noqa: PLR0402
from strix.interface.cloud.spec import CONTAINER_IMAGES_PATH, CONTAINER_SCAN_PATH
from strix.interface.finding_gate import findings_fail_build


if TYPE_CHECKING:
    import requests


_IMAGE_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


def _fields(value: object) -> dict[str, Any]:
    return cast("dict[str, Any]", value) if isinstance(value, dict) else {}


def resolve_image(selector: str, *, token: str | None) -> tuple[str, dict[str, Any]]:
    if _IMAGE_ID.fullmatch(selector):
        return selector, {}
    result = _fields(http.check(http.request("GET", CONTAINER_IMAGES_PATH, token=token)))
    images = result.get("images")
    if not isinstance(images, list):
        raise http.CloudError("The platform did not return a list of container images.")
    matches = [
        image
        for image in map(_fields, cast("list[object]", images))
        if image.get("name") == selector
    ]
    next_step = "Run `strix cloud containers images list` to check image names and IDs."
    if not matches:
        raise http.CloudError(
            f"No tracked container image matches {selector!r}.", next_step=next_step
        )
    if len(matches) > 1:
        raise http.CloudError(
            f"Multiple images match {selector!r}. Use its image ID.", next_step=next_step
        )
    image_id = matches[0].get("id")
    if not isinstance(image_id, str) or not _IMAGE_ID.fullmatch(image_id):
        raise http.CloudError("The platform did not return a valid container image ID.")
    return image_id, matches[0]


def image_scan_path(image_id: str) -> str:
    return CONTAINER_SCAN_PATH.replace("{imageId}", quote(image_id, safe=""))


def check_launch(
    response: requests.Response,
    image_id: str,
    image: dict[str, Any],
    body: dict[str, Any],
    *,
    token: str | None,
) -> Any:
    if response.status_code == 403:
        payload = _fields(http.parsed(response))
        detail = payload.get("detail")
        if not payload.get("code") and isinstance(detail, str) and _is_registry_denial(detail):
            reference = _image_error_reference(image_id, image, body, token=token)
            raise http.CloudError(f"Cannot pull container image {reference!r}. {detail}")
    return http.check(response)


def _is_registry_denial(detail: str) -> bool:
    return (
        detail.startswith(
            (
                "The registry refused access to ",
                "Strix cannot assume ",
                "Strix has no Google identity to sign in with.",
            )
        )
        or " may not call ecr:GetAuthorizationToken." in detail
    )


def _image_error_reference(
    image_id: str, image: dict[str, Any], body: dict[str, Any], *, token: str | None
) -> str:
    details: dict[str, Any] = {}
    with suppress(http.CloudError):
        path = f"{CONTAINER_IMAGES_PATH}/{quote(image_id, safe='')}"
        details = _fields(http.check(http.request("GET", path, token=token)))
    record = _fields(details.get("image")) or image
    reference = str(record.get("name") or image_id)
    host = _fields(details.get("registry")).get("registry_url")
    if isinstance(host, str) and host:
        reference = f"{host}/{reference}"
    tag = body.get("tag") or (None if body.get("digest") else record.get("latest_tag"))
    if isinstance(tag, str) and tag:
        reference = f"{reference}:{tag}"
    return reference


def resolved_image_summary(result: object) -> str:
    scan = _fields(_fields(result).get("scan"))
    reference = scan.get("requested_reference")
    digest = scan.get("resolved_digest")
    parts = [value for value in (reference, digest) if isinstance(value, str) and value]
    return f"Resolved container image: {' · '.join(parts)}" if parts else ""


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
