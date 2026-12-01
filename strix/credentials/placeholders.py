"""Host-side resolution of ``{{op://Vault/Item/field}}`` placeholders in sandbox commands.

Placeholders are resolved right before sandbox execution on the host:
1. Every vault must be in ``STRIX_OP_VAULTS``.
2. Every URL/host in the command must match BOTH the referenced item's URLs
   AND the scan's authorized target scope (commands with no target URL, such
   as ``echo {{op://...}}``, are refused).
3. Secrets are bound to ephemeral one-shot shell variables inside a
   ``set +x +v`` subshell rather than literal command history, and unset on exit.
4. Every resolved secret is registered with the global redactor.
"""

from __future__ import annotations

import re
import shlex
from typing import TYPE_CHECKING

from strix.credentials.op_client import (
    ItemMetadata,
    OnePasswordClient,
    SecretReference,
    parse_secret_reference,
)
from strix.credentials.redactor import register_basic_auth, register_secret
from strix.credentials.scope import check_credential_scope, extract_command_hosts


if TYPE_CHECKING:
    from collections.abc import Sequence


PLACEHOLDER_RE = re.compile(r"\{\{(op://[^{}\r\n]+?)\}\}")


def has_secret_placeholders(text: str) -> bool:
    return bool(text and PLACEHOLDER_RE.search(text))


def find_secret_placeholders(text: str) -> list[str]:
    return [match.group(1) for match in PLACEHOLDER_RE.finditer(text)]


def _advance_quote_state(
    ch: str, *, in_single: bool, in_double: bool, escaped: bool
) -> tuple[bool, bool, bool]:
    if escaped:
        return in_single, in_double, False
    if in_single:
        return ch != "'", False, False
    if in_double:
        return False, (True if ch == "\\" else ch != '"'), ch == "\\"
    return ch == "'", ch == '"', ch == "\\"


def _format_var_expansion(var_name: str, *, in_single: bool, in_double: bool) -> str:
    if in_single:
        return f"'\"${{{var_name}}}\"'"
    if in_double:
        return f"${{{var_name}}}"
    return f'"${{{var_name}}}"'


def _rewrite_cmd_with_env_vars(cmd: str, var_by_raw_ref: dict[str, str]) -> str:
    """Replace each ``{{op://...}}`` placeholder with a shell-quote-safe ``${VAR}`` expansion.

    Walks ``cmd`` tracking single/double quote state so placeholders inside
    single quotes close/reopen the quote cleanly (``'"${VAR}"'``), inside double
    quotes expand as ``${VAR}``, and unquoted expand as ``"${VAR}"``.
    """
    out: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    idx = 0
    length = len(cmd)

    while idx < length:
        if not escaped and cmd.startswith("{{op://", idx):
            match = PLACEHOLDER_RE.match(cmd, idx)
            if match is not None and match.group(1) in var_by_raw_ref:
                out.append(
                    _format_var_expansion(
                        var_by_raw_ref[match.group(1)],
                        in_single=in_single,
                        in_double=in_double,
                    )
                )
                idx = match.end()
                continue

        ch = cmd[idx]
        out.append(ch)
        in_single, in_double, escaped = _advance_quote_state(
            ch, in_single=in_single, in_double=in_double, escaped=escaped
        )
        idx += 1

    return "".join(out)


def _wrap_with_ephemeral_env(rewritten_cmd: str, env_assignments: list[tuple[str, str]]) -> str:
    """Wrap ``rewritten_cmd`` in a subshell with one-shot env vars and tracing disabled."""
    lines = ["( set +x +v"]
    var_names = [name for name, _ in env_assignments]
    for name, value in env_assignments:
        lines.append(f"export {name}={shlex.quote(value)}")
    unset_list = " ".join(var_names)
    lines.append(f"trap 'unset {unset_list}' EXIT")
    lines.append(rewritten_cmd)
    lines.append(")")
    return "\n".join(lines)


async def resolve_command_placeholders(
    cmd: str,
    *,
    client: OnePasswordClient,
    scan_targets: Sequence[str],
) -> str:
    """Validate and resolve all ``{{op://...}}`` placeholders in ``cmd``."""
    raw_refs = find_secret_placeholders(cmd)
    if not raw_refs:
        return cmd

    parsed_refs: list[SecretReference] = [parse_secret_reference(raw) for raw in raw_refs]
    unique_refs: list[SecretReference] = []
    seen_raw: set[str] = set()
    for ref in parsed_refs:
        if ref.raw not in seen_raw:
            seen_raw.add(ref.raw)
            unique_refs.append(ref)

    command_hosts = extract_command_hosts(cmd)

    # 1. Verify vault allow-list and item metadata + host scope BEFORE resolving any secret.
    item_meta_by_key: dict[tuple[str, str], ItemMetadata] = {}
    for ref in unique_refs:
        vault = await client.resolve_allowed_vault(ref.vault)
        key = (vault.id, ref.item.lower())
        meta = item_meta_by_key.get(key)
        if meta is None:
            meta = await client.get_item_metadata(ref.item, vault=vault.id)
            item_meta_by_key[key] = meta
        check_credential_scope(
            target_hosts=command_hosts,
            item_title=meta.title,
            item_urls=meta.urls,
            scan_targets=scan_targets,
        )

    # 2. Resolve each unique reference host-side (never cached) and register with redactor.
    var_by_raw: dict[str, str] = {}
    env_assignments: list[tuple[str, str]] = []
    per_item_fields: dict[tuple[str, str], dict[str, str]] = {}

    for index, ref in enumerate(unique_refs):
        secret_value = await client.read_reference(ref)
        register_secret(secret_value)
        var_name = f"__STRIX_OP_SECRET_{index}"
        var_by_raw[ref.raw] = var_name
        env_assignments.append((var_name, secret_value))

        vault = await client.resolve_allowed_vault(ref.vault)
        item_key = (vault.id, ref.item.lower())
        per_item_fields.setdefault(item_key, {})[ref.field.strip().lower()] = secret_value

    # Also register HTTP Basic Auth user:pass combinations when both appear on one item.
    for fields_map in per_item_fields.values():
        user_val = fields_map.get("username") or fields_map.get("email") or fields_map.get("user")
        pass_val = fields_map.get("password") or fields_map.get("pass")
        if user_val and pass_val:
            register_basic_auth(user_val, pass_val)

    rewritten = _rewrite_cmd_with_env_vars(cmd, var_by_raw)
    return _wrap_with_ephemeral_env(rewritten, env_assignments)
