#!/usr/bin/env python3
"""Fake 1Password CLI (``op`` v2.42) for unit/integration tests (stdlib only).

Point ``STRIX_OP_BIN`` (or ``OnePasswordClient(binary=...)``) at this script and
configure behavior via ``FAKE_OP_STATE`` (path to a JSON file or inline JSON):

    {
      "expected_token": "ops_test_token",      # optional; rejects mismatches with 401
      "error": {"code": 1, "stderr": "..."},   # optional global failure for all commands
      "error_by_cmd": {"vault list": {...}},   # optional per-subcommand failure
      "sleep": 0.0,                            # optional delay in seconds (for timeout tests)
      "raw_stdout": "...",                     # optional raw non-JSON stdout (parse error tests)
      "vaults": [{"id": "v1", "name": "Strix Test"}],
      "items": [
        {
          "id": "item1",
          "title": "Staging Admin",
          "vault": {"id": "v1", "name": "Strix Test"},
          "category": "LOGIN",
          "urls": [{"label": "website", "primary": true, "href": "https://staging.example.com"}],
          "tags": ["staging"],
          "otp": "482913",
          "fields": [
            {"id": "username", "type": "STRING", "purpose": "USERNAME",
             "label": "username", "value": "admin@staging.example.com"},
            {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD",
             "label": "password", "value": "S3cr3t!Pass/+=1"},
            {"id": "totp", "type": "OTP", "label": "one-time password", "totp": "482913"}
          ]
        }
      ],
      "refs": {"op://Strix Test/Staging Admin/password": "S3cr3t!Pass/+=1"}
    }

If ``FAKE_OP_LOG`` is set to a file path, each invocation appends a JSON line
``{"argv": [...], "has_token": bool}`` (never writing the token value itself).
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, NoReturn


def _die(message: str, code: int = 1) -> NoReturn:
    sys.stderr.write(message.rstrip("\n") + "\n")
    sys.stderr.flush()
    sys.exit(code)


def _load_state() -> dict[str, Any]:
    raw = os.environ.get("FAKE_OP_STATE", "").strip()
    if not raw:
        return {"vaults": [], "items": [], "refs": {}}
    if raw.startswith("{"):
        data = json.loads(raw)
    else:
        data = json.loads(Path(raw).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        _die("FAKE_OP_STATE must decode to a JSON object", code=2)
    return data


def _record_call(argv: list[str]) -> None:
    log_path = os.environ.get("FAKE_OP_LOG", "").strip()
    if not log_path:
        return
    entry = {
        "argv": argv,
        "has_token": bool(os.environ.get("OP_SERVICE_ACCOUNT_TOKEN")),
        "biometric_disabled": os.environ.get("OP_BIOMETRIC_UNLOCK_ENABLED") == "false",
    }
    with Path(log_path).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def _flag_value(args: list[str], name: str) -> str | None:
    for idx, arg in enumerate(args):
        if arg == name and idx + 1 < len(args):
            return args[idx + 1]
        if arg.startswith(f"{name}="):
            return arg.split("=", 1)[1]
    return None


def _positional_args(args: list[str]) -> list[str]:
    result: list[str] = []
    skip_next = False
    value_flags = {"--vault", "--format", "--fields", "--out-file", "--tags", "--categories"}
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in value_flags:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        result.append(arg)
    return result


def _match_vault(vault_obj: dict[str, Any], spec: str) -> bool:
    return vault_obj.get("id") == spec or str(vault_obj.get("name", "")).lower() == spec.lower()


def _find_item(
    items: list[dict[str, Any]], item_ref: str, vault_spec: str | None
) -> dict[str, Any]:
    candidates = items
    if vault_spec is not None:
        candidates = [
            it
            for it in items
            if isinstance(it.get("vault"), dict) and _match_vault(it["vault"], vault_spec)
        ]
    for it in candidates:
        if it.get("id") == item_ref:
            return it
    for it in candidates:
        if str(it.get("title", "")).lower() == item_ref.lower():
            return it
    _die(f'[ERROR] "{item_ref}" isn\'t an item in vault "{vault_spec or ""}".')


def _resolve_op_ref(state: dict[str, Any], ref: str) -> str:
    explicit = state.get("refs") or {}
    if isinstance(explicit, dict) and ref in explicit:
        return str(explicit[ref])
    if not ref.startswith("op://"):
        _die(f'[ERROR] invalid secret reference "{ref}"')
    body = ref[len("op://") :]
    path_part, _, query = body.partition("?")
    parts = path_part.split("/")
    if len(parts) not in (3, 4):
        _die(f'[ERROR] invalid secret reference "{ref}"')
    vault_ref = parts[0]
    item_ref = parts[1]
    section_ref = parts[2] if len(parts) == 4 else None
    field_ref = parts[-1]

    item = _find_item(state.get("items") or [], item_ref, vault_ref)
    if query == "attribute=otp":
        otp = item.get("otp")
        if otp:
            return str(otp)
    for field in item.get("fields") or []:
        if not isinstance(field, dict):
            continue
        if section_ref is not None:
            sec = field.get("section")
            sec_match = isinstance(sec, dict) and (
                str(sec.get("label", "")).lower() == section_ref.lower()
                or str(sec.get("id", "")) == section_ref
            )
            if not sec_match:
                continue
        if (
            str(field.get("label", "")).lower() == field_ref.lower()
            or str(field.get("id", "")).lower() == field_ref.lower()
        ):
            if query == "attribute=otp" and field.get("totp"):
                return str(field["totp"])
            if "value" in field and field["value"] is not None:
                return str(field["value"])
    _die(f'[ERROR] could not find field "{field_ref}" in item "{item_ref}"')


def _check_auth_and_errors(state: dict[str, Any], argv: list[str]) -> None:
    token = os.environ.get("OP_SERVICE_ACCOUNT_TOKEN", "")
    if not token:
        _die("[ERROR] 2026/01/01 00:00:00 No accounts configured for use with 1Password CLI.")

    expected_token = state.get("expected_token")
    if isinstance(expected_token, str) and expected_token and token != expected_token:
        _die("[ERROR] 2026/01/01 00:00:00 401 Unauthorized: invalid service account token")

    global_err = state.get("error")
    if isinstance(global_err, dict):
        _die(str(global_err.get("stderr") or "error"), code=int(global_err.get("code") or 1))

    cmd_key = " ".join(argv[:2]) if len(argv) >= 2 else (argv[0] if argv else "")
    err_by_cmd = state.get("error_by_cmd") or {}
    if isinstance(err_by_cmd, dict):
        for key in (cmd_key, argv[0] if argv else ""):
            if key in err_by_cmd and isinstance(err_by_cmd[key], dict):
                err = err_by_cmd[key]
                _die(str(err.get("stderr") or "error"), code=int(err.get("code") or 1))


def _handle_item_list(state: dict[str, Any], rest: list[str]) -> None:
    vault_spec = _flag_value(rest, "--vault")
    items = state.get("items") or []
    if vault_spec is not None:
        vaults = state.get("vaults") or []
        if not any(_match_vault(v, vault_spec) for v in vaults):
            _die(f'[ERROR] "{vault_spec}" isn\'t a vault in this account.')
        items = [
            it
            for it in items
            if isinstance(it.get("vault"), dict) and _match_vault(it["vault"], vault_spec)
        ]
    summaries = [{k: v for k, v in it.items() if k not in {"fields", "otp"}} for it in items]
    sys.stdout.write(json.dumps(summaries))


def _handle_item_get(state: dict[str, Any], rest: list[str]) -> None:
    vault_spec = _flag_value(rest, "--vault")
    if vault_spec is None:
        _die("[ERROR] When using service accounts, you must specify a vault with --vault.")
    pos = _positional_args(rest)
    if not pos:
        _die("[ERROR] item identifier required")
    item = _find_item(state.get("items") or [], pos[0], vault_spec)
    if "--otp" in rest:
        otp = item.get("otp")
        if not otp:
            for field in item.get("fields") or []:
                if isinstance(field, dict) and str(field.get("type", "")).upper() == "OTP":
                    otp = field.get("totp")
                    break
        if not otp:
            _die(f'[ERROR] no OTP found for item "{pos[0]}"')
        sys.stdout.write(f"{otp}\n")
        return
    payload = {k: v for k, v in item.items() if k != "otp"}
    sys.stdout.write(json.dumps(payload))


def _handle_read(state: dict[str, Any], rest: list[str]) -> None:
    no_newline = "-n" in rest or "--no-newline" in rest
    pos = _positional_args(rest)
    if not pos:
        _die("[ERROR] secret reference required")
    value = _resolve_op_ref(state, pos[0])
    sys.stdout.write(value if no_newline else f"{value}\n")


def main() -> None:
    argv = sys.argv[1:]
    _record_call(argv)
    state = _load_state()

    sleep_s = float(state.get("sleep") or 0.0)
    if sleep_s > 0:
        time.sleep(sleep_s)

    if argv == ["--version"]:
        sys.stdout.write("2.42.0\n")
        return

    _check_auth_and_errors(state, argv)

    if "raw_stdout" in state and state["raw_stdout"] is not None:
        sys.stdout.write(str(state["raw_stdout"]))
        return

    if len(argv) >= 2 and argv[0] == "vault" and argv[1] in {"list", "ls"}:
        sys.stdout.write(json.dumps(state.get("vaults") or []))
    elif len(argv) >= 2 and argv[0] == "item" and argv[1] in {"list", "ls"}:
        _handle_item_list(state, argv[2:])
    elif len(argv) >= 2 and argv[0] == "item" and argv[1] == "get":
        _handle_item_get(state, argv[2:])
    elif argv and argv[0] == "read":
        _handle_read(state, argv[1:])
    else:
        _die(f"[ERROR] unsupported fake_op command: {' '.join(argv)}")


if __name__ == "__main__":
    main()
