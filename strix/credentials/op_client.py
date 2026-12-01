"""Host-side async 1Password CLI (``op``) client for service accounts.

Caches ONLY vault and item metadata (never secret values). Every secret value
resolved via this client is registered with the global redactor immediately
and discarded after single use.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from strix.config import load_settings
from strix.credentials.config import (
    OnePasswordConfigError,
    resolve_op_binary,
    validate_onepassword_settings,
)
from strix.credentials.redactor import register_basic_auth, register_secret


if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

    from strix.config.settings import OnePasswordSettings


logger = logging.getLogger(__name__)

_OP_REF_PREFIX = "op://"
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_ITEM_GET_CONCURRENCY = 4
_SAFE_PASSTHROUGH_ENV = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "USER",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
)


class OnePasswordError(RuntimeError):
    """Base error for 1Password CLI operations."""


class OnePasswordAuthError(OnePasswordError):
    """Service account deleted, token invalid, or insufficient vault permissions."""


class OnePasswordVaultDeniedError(OnePasswordError):
    """Requested vault is not in the ``STRIX_OP_VAULTS`` allow-list."""


class OnePasswordNotFoundError(OnePasswordError):
    """Requested vault, item, or field was not found."""


class OnePasswordRateLimitError(OnePasswordError):
    """1Password API rate limit exceeded (HTTP 429)."""


class OnePasswordTimeoutError(OnePasswordError):
    """``op`` CLI subprocess timed out."""


@dataclass(frozen=True)
class VaultInfo:
    id: str
    name: str


@dataclass(frozen=True)
class ItemFieldMeta:
    """Non-secret metadata for a single 1Password item field."""

    id: str
    label: str
    field_type: str
    purpose: str | None = None
    section: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "label": self.label,
            "type": self.field_type,
        }
        if self.purpose:
            out["purpose"] = self.purpose
        if self.section:
            out["section"] = self.section
        return out


@dataclass(frozen=True)
class ItemMetadata:
    """Non-secret metadata for a 1Password item. Never carries secret values."""

    id: str
    title: str
    vault_id: str
    vault_name: str
    category: str
    urls: tuple[str, ...]
    fields: tuple[ItemFieldMeta, ...]
    has_totp: bool
    has_passkey: bool
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "vault": self.vault_name,
            "vault_id": self.vault_id,
            "category": self.category,
            "urls": list(self.urls),
            "fields": [f.to_dict() for f in self.fields],
            "has_totp": self.has_totp,
            "has_passkey": self.has_passkey,
            **({"tags": list(self.tags)} if self.tags else {}),
        }


@dataclass(frozen=True)
class SecretReference:
    """Parsed ``op://vault/item/[section/]field[?query]`` reference."""

    raw: str
    vault: str
    item: str
    field: str
    section: str | None = None
    query: str | None = None


def parse_secret_reference(raw: str) -> SecretReference:
    """Parse and validate an ``op://`` secret reference URI."""
    cleaned = raw.strip()
    if not cleaned.startswith(_OP_REF_PREFIX):
        raise ValueError(f"Secret reference must start with '{_OP_REF_PREFIX}': {raw!r}")
    if _CONTROL_CHAR_RE.search(cleaned):
        raise ValueError("Secret reference contains control characters.")

    body = cleaned[len(_OP_REF_PREFIX) :]
    path_part, sep, query_part = body.partition("?")
    query = query_part if sep else None

    segments = path_part.split("/")
    if len(segments) not in (3, 4) or any(not seg.strip() for seg in segments):
        raise ValueError(
            "Secret reference must have the form "
            "'op://<vault>/<item>/<field>' or 'op://<vault>/<item>/<section>/<field>'."
        )
    if any(seg in {".", ".."} for seg in segments):
        raise ValueError("Secret reference contains invalid path traversal segment.")

    if len(segments) == 3:
        vault, item, field_name = segments
        section = None
    else:
        vault, item, section, field_name = segments

    return SecretReference(
        raw=cleaned,
        vault=vault,
        item=item,
        field=field_name,
        section=section,
        query=query,
    )


def _extract_urls(raw_item: dict[str, Any]) -> tuple[str, ...]:
    urls: list[str] = []
    seen: set[str] = set()
    raw_urls = raw_item.get("urls")
    if isinstance(raw_urls, list):
        for entry in raw_urls:
            if isinstance(entry, dict):
                href = entry.get("href")
                if isinstance(href, str) and href.strip() and href.strip() not in seen:
                    seen.add(href.strip())
                    urls.append(href.strip())
            elif isinstance(entry, str) and entry.strip() and entry.strip() not in seen:
                seen.add(entry.strip())
                urls.append(entry.strip())
    return tuple(urls)


def _parse_item_metadata(raw_item: dict[str, Any], fallback_vault: VaultInfo) -> ItemMetadata:
    """Extract ONLY non-secret metadata from ``op item get --format json`` output."""
    vault_obj = raw_item.get("vault")
    if isinstance(vault_obj, dict):
        vault_id = str(vault_obj.get("id") or fallback_vault.id)
        vault_name = str(vault_obj.get("name") or fallback_vault.name)
    else:
        vault_id = fallback_vault.id
        vault_name = fallback_vault.name

    fields: list[ItemFieldMeta] = []
    has_totp = False
    has_passkey = False

    raw_fields = raw_item.get("fields")
    if isinstance(raw_fields, list):
        for raw_field in raw_fields:
            if not isinstance(raw_field, dict):
                continue
            fid = str(raw_field.get("id") or "")
            label = str(raw_field.get("label") or fid)
            ftype = str(raw_field.get("type") or "UNKNOWN").upper()
            purpose_raw = raw_field.get("purpose")
            purpose = (
                str(purpose_raw).upper() if isinstance(purpose_raw, str) and purpose_raw else None
            )
            section_obj = raw_field.get("section")
            section_label: str | None = None
            if isinstance(section_obj, dict):
                sec_name = section_obj.get("label") or section_obj.get("id")
                if isinstance(sec_name, str) and sec_name.strip():
                    section_label = sec_name.strip()

            if ftype == "OTP":
                has_totp = True
            if ftype == "PASSKEY" or purpose == "PASSKEY":
                has_passkey = True

            fields.append(
                ItemFieldMeta(
                    id=fid,
                    label=label,
                    field_type=ftype,
                    purpose=purpose,
                    section=section_label,
                )
            )

    raw_tags = raw_item.get("tags")
    tags = (
        tuple(str(t) for t in raw_tags if isinstance(t, str) and t.strip())
        if isinstance(raw_tags, list)
        else ()
    )

    return ItemMetadata(
        id=str(raw_item.get("id") or ""),
        title=str(raw_item.get("title") or ""),
        vault_id=vault_id,
        vault_name=vault_name,
        category=str(raw_item.get("category") or "UNKNOWN"),
        urls=_extract_urls(raw_item),
        fields=tuple(fields),
        has_totp=has_totp,
        has_passkey=has_passkey,
        tags=tags,
    )


def _map_op_error(returncode: int, stderr: str) -> OnePasswordError:
    """Map ``op`` CLI stderr/returncode into a clear, secret-free exception."""
    detail = stderr.strip()
    lower = detail.lower()

    if "service account deleted" in lower or ("403" in lower and "deleted" in lower):
        return OnePasswordAuthError(
            "1Password service account has been deleted (HTTP 403 Service Account Deleted). "
            "Create a new service account token and update OP_SERVICE_ACCOUNT_TOKEN."
        )
    if (
        "401" in lower
        or "unauthorized" in lower
        or "invalid token" in lower
        or "no accounts configured" in lower
        or "not signed in" in lower
        or "authentication" in lower
    ):
        return OnePasswordAuthError(
            "1Password authentication failed. Verify OP_SERVICE_ACCOUNT_TOKEN is valid and active."
        )
    if (
        "403" in lower
        or "forbidden" in lower
        or "access denied" in lower
        or "does not have permission" in lower
        or "insufficient permissions" in lower
    ):
        return OnePasswordAuthError(
            "1Password service account lacks permission for this vault or item (HTTP 403)."
        )
    if "429" in lower or "rate limit" in lower or "too many requests" in lower:
        return OnePasswordRateLimitError(
            "1Password API rate limit reached (HTTP 429). Wait before retrying."
        )
    if (
        "isn't a vault" in lower
        or "could not find vault" in lower
        or "isn't an item" in lower
        or "could not find item" in lower
        or "could not find field" in lower
        or "does not have a field" in lower
        or "no otp" in lower
        or "not found" in lower
    ):
        summary = detail.splitlines()[0][:240] if detail else "resource not found"
        return OnePasswordNotFoundError(f"1Password lookup failed: {summary}")

    summary = detail.splitlines()[0][:240] if detail else f"exit status {returncode}"
    return OnePasswordError(f"1Password CLI failed (exit {returncode}): {summary}")


def _matches_vault_entry(vault: VaultInfo, allowed_entry: str) -> bool:
    return vault.id == allowed_entry or vault.name.lower() == allowed_entry.lower()


def _field_matches_key(raw_field: dict[str, Any], requested: str) -> bool:
    target = requested.strip().lower()
    if not target:
        return False
    label = str(raw_field.get("label") or "").strip().lower()
    fid = str(raw_field.get("id") or "").strip().lower()
    purpose = str(raw_field.get("purpose") or "").strip().lower()
    section_obj = raw_field.get("section")
    section_label = (
        str(section_obj.get("label") or section_obj.get("id") or "").strip().lower()
        if isinstance(section_obj, dict)
        else ""
    )
    if target in {label, fid, purpose}:
        return True
    return bool(
        section_label and target in {f"{section_label}.{label}", f"{section_label}/{label}"}
    )


class OnePasswordClient:
    """Async host-side wrapper around the ``op`` CLI.

    - Validates ``STRIX_OP_VAULTS`` and enforces the allow-list on every operation.
    - Caches vault and item *metadata* only.
    - Never caches secret values; every resolved secret is registered with the
      global :class:`~strix.credentials.redactor.SecretRedactor`.
    """

    def __init__(
        self,
        settings: OnePasswordSettings | None = None,
        *,
        binary: Path | str | None = None,
        timeout: float | None = None,
    ) -> None:
        self._settings = settings if settings is not None else load_settings().onepassword
        resolved = validate_onepassword_settings(self._settings, check_binary=binary is None)
        if not self._settings.is_enabled:
            raise OnePasswordConfigError("1Password integration is not enabled.")
        self._binary = (
            str(binary)
            if binary is not None
            else str(resolved or resolve_op_binary(self._settings))
        )
        self._timeout = float(timeout if timeout is not None else self._settings.timeout)
        self._token = (self._settings.service_account_token or "").strip()
        register_secret(self._token)

        self._vaults_cache: tuple[VaultInfo, ...] | None = None
        self._items_by_vault_cache: dict[str, tuple[ItemMetadata, ...]] = {}

    @property
    def allowed_vault_specs(self) -> tuple[str, ...]:
        return self._settings.allowed_vaults

    def clear_cache(self) -> None:
        self._vaults_cache = None
        self._items_by_vault_cache.clear()

    def _op_env(self) -> dict[str, str]:
        env: dict[str, str] = {
            key: os.environ[key] for key in _SAFE_PASSTHROUGH_ENV if key in os.environ
        }
        env["OP_SERVICE_ACCOUNT_TOKEN"] = self._token
        env["OP_BIOMETRIC_UNLOCK_ENABLED"] = "false"
        return env

    async def _run_op(self, *args: str) -> str:
        try:
            proc = await asyncio.create_subprocess_exec(
                self._binary,
                *args,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self._op_env(),
            )
        except OSError as exc:
            raise OnePasswordConfigError(
                f"Failed to execute 1Password CLI '{self._binary}': {exc}"
            ) from exc

        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=self._timeout)
        except TimeoutError as exc:
            proc.kill()
            await proc.wait()
            raise OnePasswordTimeoutError(
                f"1Password CLI timed out after {self._timeout:.1f}s."
            ) from exc

        stdout = stdout_b.decode("utf-8", errors="replace")
        stderr = stderr_b.decode("utf-8", errors="replace")
        if proc.returncode != 0:
            raise _map_op_error(proc.returncode or 1, stderr)
        return stdout

    async def _run_op_json(self, *args: str) -> Any:
        stdout = await self._run_op(*args, "--format", "json")
        try:
            return json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise OnePasswordError("1Password CLI returned unexpected non-JSON output.") from exc

    async def list_vaults(self) -> tuple[VaultInfo, ...]:
        """Return all vaults accessible to the service account that are in ``STRIX_OP_VAULTS``."""
        if self._vaults_cache is not None:
            return self._vaults_cache

        raw = await self._run_op_json("vault", "list")
        if not isinstance(raw, list):
            raise OnePasswordError("1Password 'vault list' did not return a JSON array.")

        allowed: list[VaultInfo] = []
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            vid = str(entry.get("id") or "").strip()
            vname = str(entry.get("name") or "").strip()
            if not vid:
                continue
            vault = VaultInfo(id=vid, name=vname or vid)
            if any(_matches_vault_entry(vault, spec) for spec in self._settings.allowed_vaults):
                allowed.append(vault)

        self._vaults_cache = tuple(allowed)
        return self._vaults_cache

    async def resolve_allowed_vault(self, vault_ref: str) -> VaultInfo:
        """Resolve ``vault_ref`` (name or ID) against the allow-list; raise if denied."""
        cleaned = vault_ref.strip()
        if not cleaned:
            raise OnePasswordVaultDeniedError("Vault name or ID must not be empty.")
        vaults = await self.list_vaults()
        for vault in vaults:
            if _matches_vault_entry(vault, cleaned):
                return vault
        raise OnePasswordVaultDeniedError(
            f"Vault {vault_ref!r} is not in STRIX_OP_VAULTS allow-list or is inaccessible "
            "to the service account."
        )

    async def _list_vault_items(self, vault: VaultInfo) -> tuple[ItemMetadata, ...]:
        cached = self._items_by_vault_cache.get(vault.id)
        if cached is not None:
            return cached

        raw_summaries = await self._run_op_json("item", "list", "--vault", vault.id)
        if not isinstance(raw_summaries, list):
            raise OnePasswordError("1Password 'item list' did not return a JSON array.")

        item_ids = [
            str(entry.get("id") or "").strip()
            for entry in raw_summaries
            if isinstance(entry, dict) and str(entry.get("id") or "").strip()
        ]

        semaphore = asyncio.Semaphore(_ITEM_GET_CONCURRENCY)

        async def _fetch_meta(item_id: str) -> ItemMetadata | None:
            async with semaphore:
                raw_item = await self._run_op_json("item", "get", item_id, "--vault", vault.id)
            if not isinstance(raw_item, dict):
                return None
            return _parse_item_metadata(raw_item, vault)

        fetched = await asyncio.gather(*(_fetch_meta(item_id) for item_id in item_ids))
        items = tuple(meta for meta in fetched if meta is not None)
        self._items_by_vault_cache[vault.id] = items
        return items

    async def list_items(
        self,
        *,
        query: str | None = None,
        vault: str | None = None,
    ) -> list[ItemMetadata]:
        """List non-secret item metadata across allowed vaults, optionally filtered."""
        vaults = (
            (await self.resolve_allowed_vault(vault),)
            if vault is not None and vault.strip()
            else await self.list_vaults()
        )
        results: list[ItemMetadata] = []
        for v in vaults:
            results.extend(await self._list_vault_items(v))

        q = (query or "").strip().lower()
        if not q:
            return results

        return [item for item in results if self._item_matches_query(item, q)]

    @staticmethod
    def _item_matches_query(item: ItemMetadata, query_lower: str) -> bool:
        haystacks = (
            item.id,
            item.title,
            item.category,
            item.vault_name,
            *item.urls,
            *item.tags,
        )
        return any(query_lower in h.lower() for h in haystacks)

    async def get_item_metadata(
        self,
        item_ref: str,
        *,
        vault: str | None = None,
    ) -> ItemMetadata:
        """Resolve an item by ID or title across allowed vaults (metadata only)."""
        cleaned = item_ref.strip()
        if not cleaned:
            raise OnePasswordNotFoundError("Item name or ID must not be empty.")

        items = await self.list_items(vault=vault)
        exact_id = [it for it in items if it.id == cleaned]
        if len(exact_id) == 1:
            return exact_id[0]

        exact_title = [it for it in items if it.title.lower() == cleaned.lower()]
        if len(exact_title) == 1:
            return exact_title[0]
        if len(exact_title) > 1:
            vaults_str = ", ".join(sorted({it.vault_name for it in exact_title}))
            raise OnePasswordError(
                f"Multiple 1Password items match {item_ref!r} (vaults: {vaults_str}). "
                "Specify the item ID or pass 'vault'."
            )

        raise OnePasswordNotFoundError(
            f"No 1Password item matching {item_ref!r} found in allowed vaults."
        )

    async def _resolve_single_field(
        self,
        item: ItemMetadata,
        raw_fields: list[dict[str, Any]],
        key: str,
    ) -> str:
        for raw_field in raw_fields:
            if not _field_matches_key(raw_field, key):
                continue
            ftype = str(raw_field.get("type") or "").upper()
            if ftype == "PASSKEY":
                raise OnePasswordError(
                    f"Field '{key}' on '{item.title}' is a native 1Password PASSKEY. "
                    "1Password service accounts cannot export passkey private keys or "
                    "perform WebAuthn assertions."
                )
            if ftype == "OTP":
                totp_val = raw_field.get("totp")
                return (
                    totp_val
                    if isinstance(totp_val, str) and totp_val.strip()
                    else await self.get_totp(item)
                )
            raw_val = raw_field.get("value")
            if isinstance(raw_val, str):
                return raw_val
            break
        raise OnePasswordNotFoundError(
            f"Field {key!r} not found or empty on 1Password item '{item.title}'."
        )

    async def fetch_fields(
        self,
        item: ItemMetadata,
        field_keys: Iterable[str],
        *,
        skip_redact_keys: Iterable[str] = (),
    ) -> dict[str, str]:
        """Fetch requested field values for a single use (NEVER cached).

        Registers every resolved secret and any username:password Basic-auth pair
        with the global redactor before returning. ``skip_redact_keys`` may name
        non-secret public metadata fields (such as a WebAuthn ``rp_id`` domain)
        that must not cause the target hostname to be redacted.
        """
        await self.resolve_allowed_vault(item.vault_id)
        requested = [k for k in field_keys if k.strip()]
        if not requested:
            return {}
        skip_redact = {k.strip().lower() for k in skip_redact_keys}

        raw_item = await self._run_op_json("item", "get", item.id, "--vault", item.vault_id)
        if not isinstance(raw_item, dict):
            raise OnePasswordError("1Password 'item get' did not return a JSON object.")

        raw_list = raw_item.get("fields")
        if not isinstance(raw_list, list):
            raise OnePasswordNotFoundError(f"Item '{item.title}' has no readable fields.")
        raw_fields = [f for f in raw_list if isinstance(f, dict)]

        username_val = next(
            (
                v
                for f in raw_fields
                if str(f.get("purpose") or "").upper() == "USERNAME"
                and isinstance((v := f.get("value")), str)
                and v
            ),
            None,
        )
        password_val = next(
            (
                v
                for f in raw_fields
                if str(f.get("purpose") or "").upper() == "PASSWORD"
                and isinstance((v := f.get("value")), str)
                and v
            ),
            None,
        )

        resolved: dict[str, str] = {}
        for key in requested:
            matched_value = await self._resolve_single_field(item, raw_fields, key)
            if key.strip().lower() not in skip_redact:
                register_secret(matched_value)
            resolved[key] = matched_value

        if username_val and password_val:
            register_basic_auth(username_val, password_val)
        return resolved

    async def get_totp(self, item: ItemMetadata) -> str:
        """Fetch the live TOTP code for ``item`` (NEVER cached)."""
        await self.resolve_allowed_vault(item.vault_id)
        raw = await self._run_op("item", "get", item.id, "--vault", item.vault_id, "--otp")
        code = raw.strip()
        if not code:
            raise OnePasswordNotFoundError(f"Item '{item.title}' did not return a TOTP code.")
        register_secret(code)
        return code

    async def read_reference(self, ref: SecretReference) -> str:
        """Resolve an ``op://`` secret reference for a single use (NEVER cached)."""
        await self.resolve_allowed_vault(ref.vault)
        value = await self._run_op("read", "--no-newline", ref.raw)
        if not value:
            raise OnePasswordNotFoundError(
                f"1Password secret reference returned empty value: {ref.raw}"
            )
        register_secret(value)
        return value
