"""Per-run web2→web3 asset map store — mirrored to ``{state_dir}/web3_assets.json``.

Hybrid web2/web3 targets split identity and authority across two planes: web2
endpoints manage accounts, signing flows, and key-recovery/export mechanisms,
while on-chain contracts enforce roles, allowances, and ownership for wallet
addresses. This store lets every agent in a scan record discovered assets and
links between them so the team can see where web2 key-material exposure meets
on-chain privilege ("seams").

All secret material is scrubbed before anything enters memory or disk. Agents
record *that* key material is recoverable and *how*, never the key material
itself.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import tempfile
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from agents import RunContextWrapper, function_tool


logger = logging.getLogger(__name__)


_assets_storage: dict[str, dict[str, Any]] = {}
_assets_lock = threading.RLock()
_assets_path: Path | None = None
_ENTRY_ID_GENERATION_ATTEMPTS = 1024

VALID_KINDS: tuple[str, ...] = (
    "wallet_address",
    "key_export_endpoint",
    "key_recovery_flow",
    "mpc_share_endpoint",
    "session_key_api",
    "signer_service",
    "signing_action",
    "relayer",
    "paymaster",
    "deposit_address",
    "contract",
    "privilege",
)

_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

# Redaction patterns — applied in order to `value` and `details` before storage.
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 -]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 -]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_EXTENDED_PRIVATE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:xprv|tprv)[A-Za-z0-9]{12,}(?![A-Za-z0-9])"
)
_JSON_SECRET_FIELD_RE = re.compile(
    r"""(["'])(?P<key>privateKey|private_key|mnemonic|seed|secret|share)\1"""
    r"""(\s*:\s*)"""
    r"""(?:"""
    r'''"(?:[^"\\]|\\.)*"'''
    r"""|'(?:[^'\\]|\\.)*'"""
    r"""|\[[^\[\]{}]*\]"""
    r"""|\{[^{}]*\}"""
    r"""|-?\d+(?:\.\d+)?"""
    r""")""",
    re.IGNORECASE,
)
_HEX_32_BYTE_RE = re.compile(r"(?<![0-9a-fA-F])(0[xX])?[0-9a-fA-F]{64}(?![0-9a-fA-F])")


def _replace_json_secret(match: re.Match[str]) -> str:
    quote = match.group(1)
    key = match.group("key")
    sep = match.group(3)
    return f'{quote}{key}{quote}{sep}"<redacted:secret-field>"'


def redact_secrets(text: str) -> str:
    """Scrub private keys, mnemonics, extended keys, and secret JSON values.

    40-hex Ethereum addresses (with or without ``0x``) are preserved intact.
    """
    if not text:
        return text
    redacted = _PEM_PRIVATE_KEY_RE.sub("<redacted:pem-private-key>", text)
    redacted = _JSON_SECRET_FIELD_RE.sub(_replace_json_secret, redacted)
    redacted = _EXTENDED_PRIVATE_KEY_RE.sub("<redacted:extended-private-key>", redacted)
    return _HEX_32_BYTE_RE.sub("<redacted:32-byte-hex>", redacted)


def _caller_identity(ctx: RunContextWrapper[Any]) -> tuple[str | None, str | None]:
    """Return the ``(agent_id, agent_name)`` of the agent invoking this tool."""
    raw_ctx: Any = ctx.context
    inner: dict[str, Any] = cast("dict[str, Any]", raw_ctx) if isinstance(raw_ctx, dict) else {}
    raw_agent_id: Any = inner.get("agent_id")
    agent_id = raw_agent_id if isinstance(raw_agent_id, str) else None
    agent_name: str | None = None
    coordinator: Any = inner.get("coordinator")
    if agent_id is not None and coordinator is not None:
        names: Any = getattr(coordinator, "names", {})
        if isinstance(names, dict):
            raw_agent_name: Any = cast("dict[str, Any]", names).get(agent_id)
            agent_name = raw_agent_name if isinstance(raw_agent_name, str) else None
    return agent_id, agent_name


def _generate_entry_id() -> str | None:
    """Allocate an unused entry id. Callers must already hold ``_assets_lock``."""
    for _ in range(_ENTRY_ID_GENERATION_ATTEMPTS):
        entry_id = uuid.uuid4().hex[:6]
        if entry_id not in _assets_storage:
            return entry_id
    return None


def _copy_entry(eid: str, entry: dict[str, Any]) -> dict[str, Any]:
    copied = dict(entry)
    copied["entry_id"] = eid
    raw_links: object = copied.get("linked_to")
    if isinstance(raw_links, list):
        copied["linked_to"] = [str(x) for x in cast("list[object]", raw_links)]
    else:
        copied["linked_to"] = []
    copied["key_material_recoverable"] = bool(copied.get("key_material_recoverable", False))
    return copied


def hydrate_web3_assets_from_disk(state_dir: Path) -> None:
    """Load persisted web3 assets from ``{state_dir}/web3_assets.json``."""
    global _assets_path  # noqa: PLW0603
    _assets_path = state_dir / "web3_assets.json"
    with _assets_lock:
        _assets_storage.clear()
        if not _assets_path.exists():
            return
        try:
            data: object = json.loads(_assets_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception(
                "web3_assets.json at %s is unreadable; starting with empty asset map",
                _assets_path,
            )
            return
        if not isinstance(data, dict):
            return
        for eid, entry in cast("dict[object, object]", data).items():
            if isinstance(eid, str) and isinstance(entry, dict):
                _assets_storage[eid] = _copy_entry(eid, cast("dict[str, Any]", entry))
        logger.info(
            "web3 assets hydrated from %s (%d entr(ies))",
            _assets_path,
            len(_assets_storage),
        )


def _persist_locked() -> None:
    """Atomically mirror the asset store to disk. Callers must hold ``_assets_lock``."""
    path = _assets_path
    if path is None:
        return
    try:
        payload = json.dumps(_assets_storage, ensure_ascii=False, default=str)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp.write(payload)
            tmp_path = Path(tmp.name)
        tmp_path.replace(path)
    except Exception:
        logger.exception("web3 assets persist to %s failed", path)


def get_web3_asset_entries() -> list[dict[str, Any]]:
    """Return every recorded web3 asset entry, oldest first."""
    with _assets_lock:
        entries = [_copy_entry(eid, entry) for eid, entry in _assets_storage.items()]
    entries.sort(key=lambda e: str(e.get("recorded_at", "")))
    return entries


def _normalize_kind(kind: str) -> str:
    return kind.strip().lower().replace("-", "_").replace(" ", "_")


def _validate(*, kind: str, value: str, source: str) -> tuple[str, list[str]]:
    errors: list[str] = []
    normalized = _normalize_kind(kind)
    if normalized not in VALID_KINDS:
        errors.append(f"Invalid kind: {kind!r}. Must be one of: {list(VALID_KINDS)}")
    if not value.strip():
        errors.append("value cannot be empty - provide the address, endpoint, contract, or edge")
    if not source.strip():
        errors.append("source cannot be empty - name where this asset was discovered")
    return normalized, errors


def _normalize_links(linked_to: list[str] | None, *, exclude_id: str | None = None) -> list[str]:
    if not linked_to:
        return []
    result: list[str] = []
    seen: set[str] = set()
    for raw in linked_to:
        cleaned = redact_secrets(raw.strip())
        if not cleaned or cleaned == exclude_id or cleaned in seen:
            continue
        seen.add(cleaned)
        result.append(cleaned)
    return result


def _merge_details(existing: str, addition: str) -> str:
    if not addition:
        return existing
    if not existing:
        return addition
    existing_lines = [line.strip() for line in existing.splitlines() if line.strip()]
    new_lines = [line.strip() for line in addition.splitlines() if line.strip()]
    to_append = [line for line in new_lines if line not in existing_lines]
    if not to_append:
        return existing
    return "\n".join([existing, *to_append])


def _find_duplicate_locked(kind: str, value_lower: str) -> tuple[str, dict[str, Any]] | None:
    """Find an existing entry matching ``(kind, value.lower())``. Hold ``_assets_lock``."""
    for entry_id, entry in _assets_storage.items():
        if (
            str(entry.get("kind", "")) == kind
            and str(entry.get("value", "")).lower() == value_lower
        ):
            return entry_id, entry
    return None


def record_asset_entry(
    kind: str,
    value: str,
    source: str,
    details: str = "",
    user: str = "",
    linked_to: list[str] | None = None,
    key_material_recoverable: bool = False,
    recorded_by: str | None = None,
) -> dict[str, Any]:
    """Record or merge a web2→web3 asset entry (plain Python API, no tool context).

    Deduplicates on ``(kind, value.lower())``, merging ``details``, ``linked_to``,
    and ``key_material_recoverable`` (logical OR). Mandatory redaction is applied
    to ``value`` and ``details`` before anything is stored or persisted.
    """
    normalized_kind, errors = _validate(kind=kind, value=value, source=source)
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    raw_value = value.strip()
    raw_details = details.strip()
    clean_value = redact_secrets(raw_value)
    clean_details = redact_secrets(raw_details)
    was_redacted = (clean_value != raw_value) or (clean_details != raw_details)

    clean_source = source.strip()
    clean_user = user.strip()
    clean_recorded_by = (recorded_by or "").strip()

    with _assets_lock:
        duplicate = _find_duplicate_locked(normalized_kind, clean_value.lower())
        if duplicate is not None:
            existing_id, existing = duplicate
            existing["details"] = _merge_details(str(existing.get("details", "")), clean_details)
            merged_links = _normalize_links(
                [
                    *(
                        cast("list[str]", existing["linked_to"])
                        if isinstance(existing.get("linked_to"), list)
                        else []
                    ),
                    *(linked_to or []),
                ],
                exclude_id=existing_id,
            )
            existing["linked_to"] = merged_links
            existing["key_material_recoverable"] = bool(
                existing.get("key_material_recoverable", False)
            ) or bool(key_material_recoverable)
            if clean_user and not str(existing.get("user", "")).strip():
                existing["user"] = clean_user
            if clean_recorded_by and not str(existing.get("recorded_by", "")).strip():
                existing["recorded_by"] = clean_recorded_by
            _persist_locked()
            snapshot = _copy_entry(existing_id, existing)
            logger.info(
                "Web3 asset merged: id=%s kind=%s value=%s",
                existing_id,
                normalized_kind,
                clean_value,
            )
            return {
                "success": True,
                "entry_id": existing_id,
                "merged": True,
                "redacted": was_redacted,
                "entry": snapshot,
            }

        entry_id = _generate_entry_id()
        if entry_id is None:
            return {"success": False, "error": "Could not allocate a web3 asset entry id"}

        entry: dict[str, Any] = {
            "entry_id": entry_id,
            "kind": normalized_kind,
            "value": clean_value,
            "user": clean_user,
            "source": clean_source,
            "details": clean_details,
            "linked_to": _normalize_links(linked_to, exclude_id=entry_id),
            "key_material_recoverable": bool(key_material_recoverable),
            "recorded_by": clean_recorded_by,
            "recorded_at": datetime.now(UTC).isoformat(),
        }
        _assets_storage[entry_id] = entry
        _persist_locked()
        snapshot = _copy_entry(entry_id, entry)

    logger.info(
        "Web3 asset recorded: id=%s kind=%s value=%s",
        entry_id,
        normalized_kind,
        clean_value,
    )
    return {
        "success": True,
        "entry_id": entry_id,
        "merged": False,
        "redacted": was_redacted,
        "entry": snapshot,
    }


def _is_explicitly_linked(wallet: dict[str, Any], other: dict[str, Any]) -> bool:
    wallet_id = str(wallet.get("entry_id", ""))
    wallet_val_lower = str(wallet.get("value", "")).lower()
    other_id = str(other.get("entry_id", ""))
    other_val_lower = str(other.get("value", "")).lower()

    wallet_links = {str(x).lower() for x in cast("list[Any]", wallet.get("linked_to", []))}
    other_links = {str(x).lower() for x in cast("list[Any]", other.get("linked_to", []))}

    return (
        wallet_id.lower() in other_links
        or (bool(wallet_val_lower) and wallet_val_lower in other_links)
        or other_id.lower() in wallet_links
        or (bool(other_val_lower) and other_val_lower in wallet_links)
    )


def _build_map_and_seams(
    all_entries: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    wallets = [e for e in all_entries if e.get("kind") == "wallet_address"]
    non_wallets = [e for e in all_entries if e.get("kind") != "wallet_address"]

    # Map each wallet entry_id -> list of linked non-wallet entries.
    linked_by_wallet: dict[str, list[dict[str, Any]]] = {str(w["entry_id"]): [] for w in wallets}
    explicitly_matched_non_wallets: set[str] = set()

    for other in non_wallets:
        other_id = str(other["entry_id"])
        for wallet in wallets:
            if _is_explicitly_linked(wallet, other):
                linked_by_wallet[str(wallet["entry_id"])].append(other)
                explicitly_matched_non_wallets.add(other_id)

    # Fallback: associate unlinked entries that mention a wallet's 0x address in value/details.
    for other in non_wallets:
        other_id = str(other["entry_id"])
        if other_id in explicitly_matched_non_wallets:
            continue
        haystack = f"{other.get('value', '')}\n{other.get('details', '')}".lower()
        for wallet in wallets:
            w_val = str(wallet.get("value", ""))
            if _EVM_ADDRESS_RE.match(w_val) and w_val.lower() in haystack:
                linked_by_wallet[str(wallet["entry_id"])].append(other)

    wallet_map: dict[str, dict[str, Any]] = {}
    seams: list[dict[str, Any]] = []

    for wallet in wallets:
        w_id = str(wallet["entry_id"])
        w_val = str(wallet.get("value", ""))
        linked = linked_by_wallet.get(w_id, [])
        endpoints = [e for e in linked if e.get("kind") != "privilege"]
        privileges = [e for e in linked if e.get("kind") == "privilege"]

        recoverable_endpoints = [
            e for e in endpoints if bool(e.get("key_material_recoverable", False))
        ]
        recoverable = bool(wallet.get("key_material_recoverable", False)) or bool(
            recoverable_endpoints
        )

        wallet_map[w_val] = {
            "entry_id": w_id,
            "wallet_address": w_val,
            "user": str(wallet.get("user", "")),
            "source": str(wallet.get("source", "")),
            "details": str(wallet.get("details", "")),
            "key_material_recoverable": recoverable,
            "endpoints": endpoints,
            "privileges": privileges,
        }

        if recoverable and privileges:
            seams.append(
                {
                    "entry_id": w_id,
                    "wallet_address": w_val,
                    "user": str(wallet.get("user", "")),
                    "source": str(wallet.get("source", "")),
                    "details": str(wallet.get("details", "")),
                    "key_material_recoverable": True,
                    "recovery_sources": recoverable_endpoints or endpoints,
                    "privileges": privileges,
                }
            )

    return wallet_map, seams


def _list_impl(*, kind: str = "", user: str = "", query: str = "") -> dict[str, Any]:
    normalized_kind: str | None = None
    if kind.strip():
        normalized_kind = _normalize_kind(kind)
        if normalized_kind not in VALID_KINDS:
            return {
                "success": False,
                "error": f"Invalid kind: {kind!r}. Must be one of: {list(VALID_KINDS)}",
            }

    all_entries = get_web3_asset_entries()
    user_needle = user.strip().lower()
    query_needle = query.strip().lower()

    filtered: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for entry in all_entries:
        e_kind = str(entry.get("kind", ""))
        counts[e_kind] = counts.get(e_kind, 0) + 1

        if normalized_kind and e_kind != normalized_kind:
            continue
        if user_needle and user_needle not in str(entry.get("user", "")).lower():
            continue
        if query_needle:
            searchable = " ".join(
                str(entry.get(field, ""))
                for field in ("entry_id", "kind", "value", "user", "source", "details")
            ).lower()
            if query_needle not in searchable:
                continue
        filtered.append(entry)

    wallet_map, seams = _build_map_and_seams(all_entries)
    kind_counts = {k: counts[k] for k in VALID_KINDS if k in counts}

    return {
        "success": True,
        "entries": filtered,
        "filtered_count": len(filtered),
        "total_count": len(all_entries),
        "kind_counts": kind_counts,
        "map": wallet_map,
        "seams": seams,
    }


@function_tool(timeout=30)
async def record_web3_asset(
    ctx: RunContextWrapper[Any],
    kind: str,
    value: str,
    source: str,
    details: str = "",
    user: str = "",
    linked_to: list[str] | None = None,
    key_material_recoverable: bool = False,
) -> str:
    """Record a web2 or web3 asset and link it into the scan's shared web2→web3 asset map.

    Use this whenever you uncover a wallet address, key-export or recovery flow,
    MPC share endpoint, session-key API, signing service, relayer, paymaster,
    deposit address, smart contract, or on-chain privilege edge. Entries are
    shared across all agents in the run and deduplicated on
    ``(kind, value.lower())`` — recording the same asset again merges new
    ``details``, ``linked_to`` ids, and ``key_material_recoverable``.

    **Key-material safety rules (strictly enforced):**

    - Record *that* key material is recoverable (``key_material_recoverable=True``)
      and *how* (endpoint, auth preconditions, response shape), **never** the key
      material itself (no private keys, mnemonics, seeds, PEM blocks, xprv/tprv,
      or MPC shares — any secrets passed in are automatically redacted).
    - Never use recovered keys outside the local anvil fork. To test on-chain
      impact of a compromised wallet, impersonate the address on the local fork
      instead.

    Args:
        kind: Asset category — one of ``wallet_address``,
            ``key_export_endpoint``, ``key_recovery_flow``,
            ``mpc_share_endpoint``, ``session_key_api``, ``signer_service``,
            ``signing_action``, ``relayer``, ``paymaster``,
            ``deposit_address``, ``contract``, or ``privilege``.
        value: Identifier for the asset — e.g. a ``0x`` address, HTTP endpoint
            (``POST /api/wallet/export``), contract address, or privilege edge
            description. Must never contain raw key material.
        source: Where this asset was discovered (e.g. ``"GET /api/me"``,
            ``"src/wallet/signer.ts"``, ``"evm_address_privileges"``).
        details: Context, auth preconditions, recovery mechanism, or privilege
            details. Never include raw private keys, seeds, or shares.
        user: Associated application user, tenant, or role (e.g.
            ``"alice@example.com"`` or ``"admin"``), if applicable.
        linked_to: Optional list of related ``entry_id`` values (or wallet
            addresses) to link this asset to in the web2→web3 map.
        key_material_recoverable: Set ``True`` when the asset exposes or leads
            to recoverable private key / seed / share material for a wallet.
    """
    agent_id, agent_name = _caller_identity(ctx)
    recorded_by = agent_name or agent_id or ""
    result = await asyncio.to_thread(
        record_asset_entry,
        kind=kind,
        value=value,
        source=source,
        details=details,
        user=user,
        linked_to=linked_to,
        key_material_recoverable=key_material_recoverable,
        recorded_by=recorded_by,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def list_web3_assets(
    ctx: RunContextWrapper[Any],
    kind: str = "",
    user: str = "",
    query: str = "",
) -> str:
    """List recorded web2→web3 assets, grouped by wallet address, plus exploitable seams.

    Returns the filtered ``entries``, a ``map`` grouping every
    ``wallet_address`` with its linked web2 endpoints and on-chain privileges,
    and ``seams`` — wallet addresses where ``key_material_recoverable`` is
    ``True`` joined with their on-chain privilege entries. Inspect ``seams`` to
    prioritize web2→web3 escalation branches to verify via impersonation on the
    local anvil fork.

    Args:
        kind: Optional asset kind filter (one of ``wallet_address``,
            ``key_export_endpoint``, ``key_recovery_flow``,
            ``mpc_share_endpoint``, ``session_key_api``, ``signer_service``,
            ``signing_action``, ``relayer``, ``paymaster``,
            ``deposit_address``, ``contract``, ``privilege``).
        user: Optional case-insensitive substring filter on the ``user`` field.
        query: Optional case-insensitive substring filter matched across
            ``value``, ``source``, ``details``, ``user``, ``kind``, and
            ``entry_id``.
    """
    result = await asyncio.to_thread(_list_impl, kind=kind, user=user, query=query)
    return json.dumps(result, ensure_ascii=False, default=str)


WEB3_ASSET_TOOLS = (record_web3_asset, list_web3_assets)
