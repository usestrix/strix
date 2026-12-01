"""Agent FunctionTools for 1Password-backed authenticated security testing.

These tools are attached to agents ONLY when the 1Password integration is enabled.
Secret values are fetched host-side, validated against the item's URLs and the
scan's target scope, injected directly into the browser, and NEVER returned to
the model context.
"""

from __future__ import annotations

import json
import logging
from typing import Any, cast

from agents import RunContextWrapper, function_tool

from strix.credentials.browser import (
    BrowserInjectionError,
    fill_browser_fields,
    get_browser_url,
    register_cdp_test_passkey,
)
from strix.credentials.config import OnePasswordConfigError
from strix.credentials.op_client import (
    OnePasswordClient,
    OnePasswordError,
)
from strix.credentials.redactor import redact_text
from strix.credentials.scope import ScopeViolationError, check_credential_scope, parse_host_spec


logger = logging.getLogger(__name__)

_TEST_PASSKEY_KEY_FIELD = "test_passkey_private_key"
_TEST_PASSKEY_CRED_ID_FIELD = "test_passkey_credential_id"
_TEST_PASSKEY_RP_ID_FIELD = "test_passkey_rp_id"
_TEST_PASSKEY_USER_HANDLE_FIELD = "test_passkey_user_handle"


def _context_dict(ctx: RunContextWrapper[Any]) -> dict[str, Any]:
    raw: Any = getattr(ctx, "context", None)
    return cast("dict[str, Any]", raw) if isinstance(raw, dict) else {}


def _get_op_client(ctx: RunContextWrapper[Any]) -> OnePasswordClient:
    inner = _context_dict(ctx)
    existing = inner.get("op_client")
    if isinstance(existing, OnePasswordClient):
        return existing
    client = OnePasswordClient()
    inner["op_client"] = client
    return client


def _get_sandbox_session(ctx: RunContextWrapper[Any]) -> Any:
    session = _context_dict(ctx).get("sandbox_session")
    if session is None:
        raise BrowserInjectionError("No active sandbox session is available in this agent context.")
    return session


def _get_scan_targets(ctx: RunContextWrapper[Any]) -> list[str]:
    raw = _context_dict(ctx).get("scan_targets")
    if not isinstance(raw, list):
        return []
    return [str(target) for target in raw if isinstance(target, str) and target.strip()]


def _error_json(message: str) -> str:
    return json.dumps({"success": False, "error": redact_text(message)}, ensure_ascii=False)


def _check_browser_scope(
    *,
    page_url: str,
    item_title: str,
    item_urls: tuple[str, ...],
    scan_targets: list[str],
) -> None:
    page_host = parse_host_spec(page_url)
    target_hosts = [page_host] if page_host is not None else []
    check_credential_scope(
        target_hosts=target_hosts,
        item_title=item_title,
        item_urls=item_urls,
        scan_targets=scan_targets,
    )


@function_tool
async def credentials_list(
    ctx: RunContextWrapper[Any],
    query: str | None = None,
    vault: str | None = None,
) -> str:
    """List test credential items available in allowed 1Password vaults (metadata only, no values).

    Returns item IDs, titles, categories, configured URLs, field labels and types,
    and whether TOTP or a native passkey is present. Secret values are never returned.

    Args:
        query: Optional case-insensitive filter matched against item title, ID, category,
            URLs, tags, or vault name.
        vault: Optional vault name or ID (must be in the configured STRIX_OP_VAULTS allow-list).
    """
    try:
        client = _get_op_client(ctx)
        items = await client.list_items(query=query, vault=vault)
    except (OnePasswordConfigError, OnePasswordError) as exc:
        return _error_json(str(exc))

    return json.dumps(
        {
            "success": True,
            "count": len(items),
            "items": [item.to_dict() for item in items],
        },
        ensure_ascii=False,
    )


@function_tool(strict_mode=False)
async def credentials_fill_browser(
    ctx: RunContextWrapper[Any],
    item: str,
    fields: dict[str, str],
    submit: str | bool = False,
    vault: str | None = None,
    session: str | None = None,
    cdp_port: int | None = None,
) -> str:
    """Fill 1Password credential fields directly into the agent's browser without revealing values.

    Verifies that the active browser page URL matches BOTH the item's configured URLs
    and the scan's authorized target scope before resolving secrets.

    Args:
        item: 1Password item ID or exact title (discovered via credentials_list).
        fields: Mapping of 1Password field label/id/purpose to browser CSS selector or
            agent-browser snapshot ref (for example ``{"username": "@e3", "password": "@e4"}``).
        submit: Optional submission action after filling: pass a button selector/ref
            (for example ``"@e5"`` or ``"button[type=submit]"``) to click it, ``True`` to
            press Enter, or ``False`` to leave the form unsubmitted.
        vault: Optional vault name or ID when disambiguating items across allowed vaults.
        session: Optional ``agent-browser --session`` name if using an isolated browser session.
        cdp_port: Optional local Chromium CDP port if driving the browser via ``--cdp``.
    """
    if not isinstance(fields, dict) or not fields:
        return _error_json("`fields` must be a non-empty mapping of field label to selector/ref.")

    try:
        client = _get_op_client(ctx)
        sandbox_session = _get_sandbox_session(ctx)
        meta = await client.get_item_metadata(item, vault=vault)
        page_url = await get_browser_url(sandbox_session, session=session, cdp_port=cdp_port)
        _check_browser_scope(
            page_url=page_url,
            item_title=meta.title,
            item_urls=meta.urls,
            scan_targets=_get_scan_targets(ctx),
        )
        resolved = await client.fetch_fields(meta, fields.keys())
        pairs = [(selector, resolved[label]) for label, selector in fields.items()]
        filled, submitted = await fill_browser_fields(
            sandbox_session,
            pairs,
            session=session,
            cdp_port=cdp_port,
            submit=submit,
        )
    except (
        OnePasswordConfigError,
        OnePasswordError,
        ScopeViolationError,
        BrowserInjectionError,
    ) as exc:
        return _error_json(str(exc))

    suffix = " and submitted" if submitted else ""
    noun = "field" if filled == 1 else "fields"
    return f"filled {filled} {noun}{suffix}"


@function_tool(strict_mode=False)
async def credentials_totp(
    ctx: RunContextWrapper[Any],
    item: str,
    selector: str,
    submit: str | bool = False,
    vault: str | None = None,
    session: str | None = None,
    cdp_port: int | None = None,
) -> str:
    """Fill the current live 1Password TOTP code directly into a browser input field.

    Never returns the TOTP code to the model context. For non-browser CLI/API requests,
    use a ``{{op://Vault/Item/one-time password?attribute=otp}}`` placeholder in
    ``exec_command`` instead.

    Args:
        item: 1Password item ID or exact title (must have ``has_totp: true``).
        selector: Browser CSS selector or agent-browser snapshot ref (for example ``"@e6"``
            or ``"input[name=otp]"``) where the TOTP code should be entered.
        submit: Optional submission action after filling: pass a button selector/ref to
            click it, ``True`` to press Enter, or ``False`` to leave unsubmitted.
        vault: Optional vault name or ID when disambiguating items across allowed vaults.
        session: Optional ``agent-browser --session`` name if using an isolated browser session.
        cdp_port: Optional local Chromium CDP port if driving the browser via ``--cdp``.
    """
    if not isinstance(selector, str) or not selector.strip():
        return _error_json("`selector` must be a non-empty CSS selector or element ref.")

    try:
        client = _get_op_client(ctx)
        sandbox_session = _get_sandbox_session(ctx)
        meta = await client.get_item_metadata(item, vault=vault)
        page_url = await get_browser_url(sandbox_session, session=session, cdp_port=cdp_port)
        _check_browser_scope(
            page_url=page_url,
            item_title=meta.title,
            item_urls=meta.urls,
            scan_targets=_get_scan_targets(ctx),
        )
        code = await client.get_totp(meta)
        _, submitted = await fill_browser_fields(
            sandbox_session,
            [(selector, code)],
            session=session,
            cdp_port=cdp_port,
            submit=submit,
        )
    except (
        OnePasswordConfigError,
        OnePasswordError,
        ScopeViolationError,
        BrowserInjectionError,
    ) as exc:
        return _error_json(str(exc))

    suffix = " and submitted" if submitted else ""
    return f"filled TOTP into {selector.strip()}{suffix}"


@function_tool
async def credentials_setup_test_passkey(
    ctx: RunContextWrapper[Any],
    item: str,
    cdp_port: int,
    vault: str | None = None,
) -> str:
    """Register a dedicated user-provisioned test passkey into Chromium via CDP WebAuthn.

    Native 1Password passkeys (``PASSKEY`` fields) cannot be exported or asserted by a
    1Password Service Account. This tool supports ONLY a separate test credential stored
    as custom fields (``test_passkey_private_key``, ``test_passkey_credential_id``,
    ``test_passkey_rp_id``, optional ``test_passkey_user_handle``) on an allowed item,
    injected into a Chromium instance running with ``--remote-debugging-port=<cdp_port>``.

    Args:
        item: 1Password item ID or exact title containing the dedicated test passkey fields.
        cdp_port: Local Chromium remote-debugging port (1-65535) inside the sandbox.
        vault: Optional vault name or ID when disambiguating items across allowed vaults.
    """
    try:
        client = _get_op_client(ctx)
        sandbox_session = _get_sandbox_session(ctx)
        meta = await client.get_item_metadata(item, vault=vault)

        field_names = {f.label.strip().lower() for f in meta.fields} | {
            f.id.strip().lower() for f in meta.fields
        }
        required = {
            _TEST_PASSKEY_KEY_FIELD,
            _TEST_PASSKEY_CRED_ID_FIELD,
            _TEST_PASSKEY_RP_ID_FIELD,
        }
        missing = sorted(required - field_names)
        if missing:
            native_note = (
                " Note: native 1Password PASSKEY fields cannot be exported or asserted by a "
                "1Password Service Account."
                if meta.has_passkey
                else ""
            )
            return _error_json(
                f"Item '{meta.title}' is missing dedicated test passkey field(s): "
                f"{', '.join(missing)}.{native_note}"
            )

        page_url = await get_browser_url(sandbox_session, cdp_port=cdp_port)
        scan_targets = _get_scan_targets(ctx)
        _check_browser_scope(
            page_url=page_url,
            item_title=meta.title,
            item_urls=meta.urls,
            scan_targets=scan_targets,
        )

        to_fetch = list(required)
        if _TEST_PASSKEY_USER_HANDLE_FIELD in field_names:
            to_fetch.append(_TEST_PASSKEY_USER_HANDLE_FIELD)
        values = await client.fetch_fields(
            meta, to_fetch, skip_redact_keys={_TEST_PASSKEY_RP_ID_FIELD}
        )

        rp_id = values[_TEST_PASSKEY_RP_ID_FIELD].strip().lower()
        rp_spec = parse_host_spec(rp_id)
        check_credential_scope(
            target_hosts=[rp_spec] if rp_spec is not None else [],
            item_title=meta.title,
            item_urls=meta.urls,
            scan_targets=scan_targets,
        )

        await register_cdp_test_passkey(
            sandbox_session,
            cdp_port=cdp_port,
            credential_id=values[_TEST_PASSKEY_CRED_ID_FIELD],
            rp_id=rp_id,
            private_key_b64=values[_TEST_PASSKEY_KEY_FIELD],
            user_handle=values.get(_TEST_PASSKEY_USER_HANDLE_FIELD),
        )
    except (
        OnePasswordConfigError,
        OnePasswordError,
        ScopeViolationError,
        BrowserInjectionError,
    ) as exc:
        return _error_json(str(exc))

    return f"registered test passkey for {rp_id}"


CREDENTIAL_TOOLS = (
    credentials_list,
    credentials_fill_browser,
    credentials_totp,
    credentials_setup_test_passkey,
)
