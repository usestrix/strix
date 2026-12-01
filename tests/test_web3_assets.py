"""Tests for the per-run web2→web3 asset map store and tools."""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool import FunctionTool
from agents.tool_context import ToolContext

from strix.tools.web3_assets import (
    VALID_KINDS,
    WEB3_ASSET_TOOLS,
    get_web3_asset_entries,
    hydrate_web3_assets_from_disk,
    list_web3_assets,
    record_asset_entry,
    record_web3_asset,
    redact_secrets,
)


if TYPE_CHECKING:
    from pathlib import Path


WALLET_A = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01"
WALLET_B = "0x1111111111111111111111111111111111111111"
WALLET_C = "0x2222222222222222222222222222222222222222"
CONTRACT_VAULT = "0x9999999999999999999999999999999999999999"


@pytest.fixture(autouse=True)
def web3_asset_store(tmp_path: Path) -> Path:
    hydrate_web3_assets_from_disk(tmp_path)
    return tmp_path


async def _invoke_tool(
    tool: FunctionTool,
    payload: dict[str, Any],
    *,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    args_json = json.dumps(payload)
    ctx: ToolContext[Any] = ToolContext(
        context=context or {},
        tool_name=tool.name,
        tool_call_id="call-1",
        tool_arguments=args_json,
    )
    raw = await tool.on_invoke_tool(ctx, args_json)
    parsed: dict[str, Any] = json.loads(str(raw))
    return parsed


async def _list_assets(*, kind: str = "", user: str = "", query: str = "") -> dict[str, Any]:
    return await _invoke_tool(list_web3_assets, {"kind": kind, "user": user, "query": query})


@pytest.mark.parametrize("kind", VALID_KINDS)
def test_all_valid_kinds_accepted(kind: str) -> None:
    result = record_asset_entry(kind=kind, value=f"item-{kind}", source="unit-test")
    assert result["success"] is True
    assert result["entry"]["kind"] == kind


def test_kind_normalization_and_validation_errors() -> None:
    ok = record_asset_entry(kind="Wallet-Address", value=WALLET_A, source="GET /api/me")
    assert ok["success"] is True
    assert ok["entry"]["kind"] == "wallet_address"

    bad_kind = record_asset_entry(kind="magic_wand", value=WALLET_B, source="GET /api/me")
    assert bad_kind["success"] is False
    assert any("Invalid kind" in e for e in bad_kind["errors"])

    empty = record_asset_entry(kind="contract", value="   ", source="")
    assert empty["success"] is False
    joined = " ".join(empty["errors"])
    assert "value" in joined
    assert "source" in joined
    assert len(get_web3_asset_entries()) == 1


def test_dedupe_and_merge_on_kind_and_value_lower() -> None:
    first = record_asset_entry(
        kind="wallet_address",
        value=WALLET_A,
        source="GET /api/me",
        details="Treasury EOA from profile response",
        linked_to=["ep0001"],
        key_material_recoverable=False,
    )
    assert first["success"] is True
    assert first["merged"] is False
    entry_id = first["entry_id"]

    second = record_asset_entry(
        kind="wallet_address",
        value=WALLET_A.lower(),
        source="POST /api/wallet/export",
        details="Treasury EOA from profile response\nExportable via /api/wallet/export",
        user="alice@example.com",
        linked_to=["ep0001", "ep0002", entry_id],
        key_material_recoverable=True,
        recorded_by="web2-agent",
    )
    assert second["success"] is True
    assert second["merged"] is True
    assert second["entry_id"] == entry_id

    # Subsequent call with key_material_recoverable=False must not clear True.
    third = record_asset_entry(
        kind="wallet_address",
        value=WALLET_A.upper().replace("0X", "0x"),
        source="evm_inspect_contract",
        details="Exportable via /api/wallet/export",
        key_material_recoverable=False,
    )
    assert third["entry_id"] == entry_id

    entries = get_web3_asset_entries()
    assert len(entries) == 1
    entry = entries[0]
    assert entry["details"].count("Treasury EOA from profile response") == 1
    assert entry["details"].count("Exportable via /api/wallet/export") == 1
    assert entry["linked_to"] == ["ep0001", "ep0002"]
    assert entry["key_material_recoverable"] is True
    assert entry["user"] == "alice@example.com"
    assert entry["recorded_by"] == "web2-agent"


def test_different_kind_same_value_creates_separate_entries() -> None:
    a = record_asset_entry(kind="wallet_address", value=WALLET_A, source="api")
    b = record_asset_entry(kind="deposit_address", value=WALLET_A, source="api")
    assert a["entry_id"] != b["entry_id"]
    assert len(get_web3_asset_entries()) == 2


async def test_linking_and_wallet_map_grouping() -> None:
    wallet = record_asset_entry(
        kind="wallet_address",
        value=WALLET_A,
        source="GET /api/me",
        user="alice",
    )
    endpoint = record_asset_entry(
        kind="key_export_endpoint",
        value="POST /api/wallet/export",
        source="proxy",
        details="Returns JSON backup when bearer token is valid",
        linked_to=[wallet["entry_id"]],
        key_material_recoverable=True,
    )
    signer = record_asset_entry(
        kind="signer_service",
        value="https://signer.internal/v1/sign",
        source="src/signer.ts",
    )
    # Link in reverse direction: wallet -> signer.
    record_asset_entry(
        kind="wallet_address",
        value=WALLET_A,
        source="src/signer.ts",
        linked_to=[signer["entry_id"]],
    )
    priv = record_asset_entry(
        kind="privilege",
        value=f"owner of {CONTRACT_VAULT}",
        source="evm_address_privileges",
        linked_to=[wallet["entry_id"]],
    )

    listed = await _list_assets()
    assert listed["success"] is True
    wallet_group = listed["map"][WALLET_A]
    endpoint_ids = {e["entry_id"] for e in wallet_group["endpoints"]}
    priv_ids = {p["entry_id"] for p in wallet_group["privileges"]}
    assert endpoint_ids == {endpoint["entry_id"], signer["entry_id"]}
    assert priv_ids == {priv["entry_id"]}
    assert wallet_group["key_material_recoverable"] is True


def test_redaction_64_hex_with_and_without_0x_preserves_40_hex_addresses(
    web3_asset_store: Path,
) -> None:
    hex64_raw = "a1b2c3d4" * 8
    hex64_prefixed = f"0x{'f0e1d2c3' * 8}"
    addr40_raw = "abcdef0123456789abcdef0123456789abcdef01"

    res = record_asset_entry(
        kind="key_export_endpoint",
        value=f"POST /export?addr={WALLET_A}&k={hex64_prefixed}",
        source="proxy",
        details=(
            f"wallet={WALLET_A} bare={addr40_raw} "
            f"leaked_prefixed={hex64_prefixed} leaked_raw={hex64_raw}"
        ),
        key_material_recoverable=True,
    )
    assert res["success"] is True
    assert res["redacted"] is True

    entry = res["entry"]
    assert hex64_raw not in entry["details"]
    assert hex64_prefixed not in entry["details"]
    assert hex64_prefixed not in entry["value"]
    assert entry["details"].count("<redacted:32-byte-hex>") == 2
    assert "<redacted:32-byte-hex>" in entry["value"]
    # 40-hex addresses must survive intact.
    assert WALLET_A in entry["value"]
    assert WALLET_A in entry["details"]
    assert addr40_raw in entry["details"]

    raw_disk = (web3_asset_store / "web3_assets.json").read_text(encoding="utf-8")
    assert hex64_raw not in raw_disk
    assert hex64_prefixed not in raw_disk
    assert WALLET_A in raw_disk


def test_redaction_pem_xprv_and_json_secret_fields(web3_asset_store: Path) -> None:
    pem_block = (
        "-----BEGIN EC PRIVATE KEY-----\n"
        "MHQCAQEEIFakeSecretKeyMaterialBody1234567890abcdef==\n"
        "-----END EC PRIVATE KEY-----"
    )
    xprv = (
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKm"
        "PGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
    )
    tprv = (
        "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWAR"
        "btRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK"
    )
    mnemonic = (
        "abandon ability able about above absent absorb abstract absurd abuse access accident"
    )
    json_payload = json.dumps(
        {
            "address": WALLET_A,
            "privateKey": "super-secret-pk-value",
            "private_key": "another-secret-pk",
            "mnemonic": mnemonic,
            "seed": "raw-seed-entropy-bytes",
            "secret": "custodian-api-secret",
            "share": "mpc-party-1-shamir-share",
        }
    )

    res = record_asset_entry(
        kind="mpc_share_endpoint",
        value="GET /api/mpc/backup",
        source="proxy",
        details=f"pem={pem_block}\nxprv={xprv}\ntprv={tprv}\nbody={json_payload}",
        key_material_recoverable=True,
    )
    assert res["success"] is True
    assert res["redacted"] is True
    details = res["entry"]["details"]

    for leaked in (
        "MHQCAQEEIFakeSecretKeyMaterialBody",
        xprv,
        tprv,
        "super-secret-pk-value",
        "another-secret-pk",
        "abandon ability able",
        "raw-seed-entropy-bytes",
        "custodian-api-secret",
        "mpc-party-1-shamir-share",
    ):
        assert leaked not in details

    assert "<redacted:pem-private-key>" in details
    assert details.count("<redacted:extended-private-key>") == 2
    assert details.count("<redacted:secret-field>") == 6
    # Sibling 40-hex address inside the same JSON object survives intact.
    assert WALLET_A in details

    # Standalone word 'xprv' in prose is preserved; only actual keys are redacted.
    assert redact_secrets("endpoint leaks xprv backup") == "endpoint leaks xprv backup"

    raw_disk = (web3_asset_store / "web3_assets.json").read_text(encoding="utf-8")
    assert "abandon ability able" not in raw_disk
    assert xprv not in raw_disk
    assert "MHQCAQEEIFakeSecretKeyMaterialBody" not in raw_disk


def test_persistence_round_trip_via_hydrate(web3_asset_store: Path) -> None:
    w = record_asset_entry(
        kind="wallet_address",
        value=WALLET_A,
        source="GET /api/me",
        details="Admin hot wallet",
        user="admin@example.com",
        key_material_recoverable=True,
        recorded_by="recon-agent",
    )
    p = record_asset_entry(
        kind="privilege",
        value=f"DEFAULT_ADMIN_ROLE on {CONTRACT_VAULT}",
        source="evm_address_privileges",
        linked_to=[w["entry_id"]],
    )

    assert (web3_asset_store / "web3_assets.json").exists()

    # Reload from disk into a freshly cleared store.
    hydrate_web3_assets_from_disk(web3_asset_store)
    entries = get_web3_asset_entries()
    assert len(entries) == 2
    by_id = {e["entry_id"]: e for e in entries}
    assert by_id[w["entry_id"]]["value"] == WALLET_A
    assert by_id[w["entry_id"]]["key_material_recoverable"] is True
    assert by_id[w["entry_id"]]["recorded_by"] == "recon-agent"
    assert by_id[p["entry_id"]]["linked_to"] == [w["entry_id"]]


def test_hydrate_handles_corrupt_json(tmp_path: Path) -> None:
    (tmp_path / "web3_assets.json").write_text("{not-valid-json", encoding="utf-8")
    hydrate_web3_assets_from_disk(tmp_path)
    assert get_web3_asset_entries() == []


async def test_list_filters() -> None:
    record_asset_entry(
        kind="wallet_address",
        value=WALLET_A,
        source="GET /api/me",
        details="Treasury multisig signer",
        user="alice@corp.io",
    )
    record_asset_entry(
        kind="key_export_endpoint",
        value="POST /api/export",
        source="app.js",
        details="Exports encrypted keystore",
        user="bob@corp.io",
    )
    record_asset_entry(
        kind="relayer",
        value="https://relay.corp.io",
        source="config.json",
        details="Gasless meta-tx forwarder",
        user="alice@corp.io",
    )

    by_kind = await _list_assets(kind="relayer")
    assert by_kind["success"] is True
    assert by_kind["filtered_count"] == 1
    assert by_kind["total_count"] == 3
    assert by_kind["entries"][0]["value"] == "https://relay.corp.io"

    by_user = await _list_assets(user="ALICE")
    assert by_user["filtered_count"] == 2

    by_query = await _list_assets(query="keystore")
    assert by_query["filtered_count"] == 1
    assert by_query["entries"][0]["kind"] == "key_export_endpoint"

    combined = await _list_assets(user="alice", query="multisig")
    assert combined["filtered_count"] == 1
    assert combined["entries"][0]["value"] == WALLET_A

    bad = await _list_assets(kind="not_a_kind")
    assert bad["success"] is False


async def test_seams_joins_recoverable_wallets_with_privileges() -> None:
    # Recoverable wallet WITH privilege -> MUST appear in seams.
    w_vuln = record_asset_entry(
        kind="wallet_address",
        value=WALLET_A,
        source="GET /api/me",
        user="ops@corp.io",
        key_material_recoverable=True,
    )
    p_vuln = record_asset_entry(
        kind="privilege",
        value=f"owner of {CONTRACT_VAULT}",
        source="evm_address_privileges",
        details="Can call withdrawAll()",
        linked_to=[w_vuln["entry_id"]],
    )

    # Non-recoverable wallet WITH privilege -> MUST NOT appear in seams.
    w_safe = record_asset_entry(
        kind="wallet_address",
        value=WALLET_B,
        source="docs",
        key_material_recoverable=False,
    )
    record_asset_entry(
        kind="privilege",
        value=f"PAUSER_ROLE on {CONTRACT_VAULT}",
        source="evm_address_privileges",
        linked_to=[w_safe["entry_id"]],
    )

    # Recoverable wallet WITHOUT any privilege -> in map, NOT in seams.
    record_asset_entry(
        kind="wallet_address",
        value=WALLET_C,
        source="GET /api/user",
        key_material_recoverable=True,
    )

    listed = await _list_assets()
    assert len(listed["map"]) == 3
    assert len(listed["seams"]) == 1

    seam = listed["seams"][0]
    assert seam["wallet_address"] == WALLET_A
    assert seam["entry_id"] == w_vuln["entry_id"]
    assert seam["key_material_recoverable"] is True
    assert [p["entry_id"] for p in seam["privileges"]] == [p_vuln["entry_id"]]


async def test_seams_joins_unlinked_privilege_mentioning_wallet_address() -> None:
    record_asset_entry(
        kind="wallet_address",
        value=WALLET_A,
        source="GET /api/me",
        key_material_recoverable=True,
    )
    priv = record_asset_entry(
        kind="privilege",
        value=f"{WALLET_A.lower()} -> MINTER_ROLE on {CONTRACT_VAULT}",
        source="evm_address_privileges",
    )

    listed = await _list_assets()
    assert len(listed["seams"]) == 1
    assert [p["entry_id"] for p in listed["seams"][0]["privileges"]] == [priv["entry_id"]]


def test_concurrent_records_dedupe_and_persist_safely(web3_asset_store: Path) -> None:
    barrier = threading.Barrier(8)

    def record_same(index: int) -> dict[str, Any]:
        barrier.wait()
        return record_asset_entry(
            kind="wallet_address",
            value=WALLET_A,
            source=f"agent-{index}",
            details=f"note-{index}",
            linked_to=[f"link-{index}"],
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(record_same, range(8)))

    assert all(r["success"] for r in results)
    assert len({r["entry_id"] for r in results}) == 1
    entries = get_web3_asset_entries()
    assert len(entries) == 1
    assert len(entries[0]["linked_to"]) == 8

    # Re-hydrate and verify disk consistency.
    hydrate_web3_assets_from_disk(web3_asset_store)
    reloaded = get_web3_asset_entries()
    assert len(reloaded) == 1
    assert len(reloaded[0]["linked_to"]) == 8


def _contains_object_param(schema: object) -> bool:
    if not isinstance(schema, dict):
        return False
    schema_dict = cast("dict[str, object]", schema)
    if schema_dict.get("type") == "object":
        return True
    for key in ("anyOf", "oneOf", "allOf"):
        variants = schema_dict.get(key)
        if isinstance(variants, list) and any(
            _contains_object_param(v) for v in cast("list[object]", variants)
        ):
            return True
    return _contains_object_param(schema_dict.get("items"))


def test_tools_are_strict_schema_friendly_without_dict_params() -> None:
    assert list(WEB3_ASSET_TOOLS) == [record_web3_asset, list_web3_assets]
    for tool in WEB3_ASSET_TOOLS:
        assert isinstance(tool, FunctionTool)
        assert tool.strict_json_schema is True
        schema = tool.params_json_schema
        assert schema.get("type") == "object"
        assert schema.get("additionalProperties") is False
        props = schema.get("properties", {})
        assert props, f"{tool.name} should declare parameters"
        for param_name, param_schema in props.items():
            assert not _contains_object_param(param_schema), (
                f"{tool.name}.{param_name} must not use dict/object schema: {param_schema}"
            )
            desc = param_schema.get("description")
            assert isinstance(desc, str) and desc.strip(), (
                f"{tool.name}.{param_name} missing description"
            )


async def test_function_tools_round_trip_json_and_caller_identity() -> None:
    coordinator = SimpleNamespace(names={"agent-7": "web3-mapper"})
    agent_ctx: dict[str, Any] = {"agent_id": "agent-7", "coordinator": coordinator}

    rec = await _invoke_tool(
        record_web3_asset,
        {
            "kind": "wallet_address",
            "value": WALLET_A,
            "source": "GET /api/wallet",
            "details": "Custodial hot wallet",
            "user": "alice",
            "linked_to": None,
            "key_material_recoverable": True,
        },
        context=agent_ctx,
    )
    assert rec["success"] is True
    assert rec["entry"]["recorded_by"] == "web3-mapper"

    await _invoke_tool(
        record_web3_asset,
        {
            "kind": "privilege",
            "value": f"UPGRADER_ROLE on {CONTRACT_VAULT}",
            "source": "evm_address_privileges",
            "details": "UUPS upgrade authority",
            "user": "",
            "linked_to": [rec["entry_id"]],
            "key_material_recoverable": False,
        },
        context=agent_ctx,
    )

    listed = await _list_assets()
    assert listed["success"] is True
    assert listed["total_count"] == 2
    assert len(listed["seams"]) == 1
    assert listed["seams"][0]["wallet_address"] == WALLET_A
