"""Tests for the host-side native EVM FunctionTools."""

from __future__ import annotations

import json
import sys
import types
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool import FunctionTool
from agents.tool_context import ToolContext

from strix.agents import factory
from strix.tools.evm import (
    EVM_TOOLS,
    evm_address_privileges,
    evm_call,
    evm_decode,
    evm_fetch_source,
    evm_forge_poc,
    evm_fork,
    evm_inspect_contract,
    evm_simulate,
    evm_slither,
)
from strix.tools.evm import tools as evm_tools


if TYPE_CHECKING:
    import io
    from collections.abc import Callable


VALID_ADDR = "0x1111111111111111111111111111111111111111"
VALID_ADDR_MIXED = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01"
VALID_ADDR_2 = "0x2222222222222222222222222222222222222222"
VALID_TX_HASH = "0x" + "ab" * 32


@dataclass
class FakeExecResult:
    stdout: bytes
    stderr: bytes = b""
    exit_code: int = 0

    def ok(self) -> bool:
        return self.exit_code == 0


class FakeSandboxSession:
    """In-memory stand-in for SandboxSession recording writes and execs."""

    def __init__(
        self,
        responses: dict[str, FakeExecResult | list[FakeExecResult]] | None = None,
        handler: Callable[[str, dict[str, Any]], FakeExecResult] | None = None,
    ) -> None:
        self.writes: list[tuple[Path, bytes]] = []
        self.execs: list[tuple[tuple[str | Path, ...], float | None, bool | list[str]]] = []
        self._responses: dict[str, list[FakeExecResult]] = {}
        for cmd, value in (responses or {}).items():
            self._responses[cmd] = list(value) if isinstance(value, list) else [value]
        self._handler = handler

    async def write(self, path: Path, data: io.IOBase) -> None:
        raw = data.read()
        content = raw if isinstance(raw, bytes) else str(raw).encode("utf-8")
        self.writes.append((path, content))

    async def exec(
        self,
        *command: str | Path,
        timeout: float | None = None,
        shell: bool | list[str] = True,
    ) -> FakeExecResult:
        self.execs.append((command, timeout, shell))
        helper_cmd = str(command[2]) if len(command) >= 3 else ""
        helper_args: dict[str, Any] = json.loads(str(command[3])) if len(command) >= 4 else {}
        if self._handler is not None:
            return self._handler(helper_cmd, helper_args)
        queue = self._responses.get(helper_cmd)
        if queue:
            return queue.pop(0) if len(queue) > 1 else queue[0]
        return FakeExecResult(stdout=json.dumps({"ok": True, "cmd": helper_cmd}).encode("utf-8"))

    def last_helper_call(self) -> tuple[str, dict[str, Any]]:
        argv, _, shell = self.execs[-1]
        assert shell is False
        assert argv[0] == "python3"
        assert argv[1] == "/workspace/evm/.helper/strix_evm_helper.py"
        return str(argv[2]), cast("dict[str, Any]", json.loads(str(argv[3])))


@pytest.fixture(autouse=True)
def stub_helper_source(monkeypatch: pytest.MonkeyPatch) -> None:
    empty_ids: set[int] = set()
    monkeypatch.setattr(evm_tools, "_load_helper_bytes", lambda: b"# fake sandbox helper\n")
    monkeypatch.setattr(evm_tools, "_UPLOADED_SESSION_IDS", empty_ids)


async def _invoke(
    tool: FunctionTool,
    args: dict[str, Any],
    *,
    session: FakeSandboxSession | None = None,
    extra_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    context: dict[str, Any] = {}
    if session is not None:
        context["sandbox_session"] = session
    if extra_context:
        context.update(extra_context)
    ctx: ToolContext[Any] = ToolContext(
        context=context,
        tool_name=tool.name,
        tool_call_id="call-evm-1",
        tool_arguments=json.dumps(args),
    )
    raw = await tool.on_invoke_tool(ctx, json.dumps(args))
    assert isinstance(raw, str)
    return cast("dict[str, Any]", json.loads(raw))


def test_evm_tools_export_order_and_docstrings() -> None:
    expected_names = (
        "evm_fork",
        "evm_inspect_contract",
        "evm_call",
        "evm_address_privileges",
        "evm_decode",
        "evm_simulate",
        "evm_fetch_source",
        "evm_slither",
        "evm_forge_poc",
    )
    assert tuple(tool.name for tool in EVM_TOOLS) == expected_names
    for tool in EVM_TOOLS:
        assert isinstance(tool, FunctionTool)
        desc = tool.description.lower()
        assert "fork" in desc
        assert "impersonation" in desc
        assert "key" in desc
        assert "read-only" in desc


def test_every_tool_strict_schema_and_factory_build() -> None:
    for tool in EVM_TOOLS:
        assert isinstance(tool, FunctionTool)
        assert tool.strict_json_schema is True
        schema = tool.params_json_schema
        assert schema.get("type") == "object"
        assert schema.get("additionalProperties") is False
        props = cast("dict[str, Any]", schema.get("properties", {}))
        assert set(cast("list[str]", schema.get("required", []))) == set(props.keys())
        for prop_schema in props.values():
            assert isinstance(prop_schema, dict)
            prop_dict = cast("dict[str, Any]", prop_schema)
            assert prop_dict.get("type") != "object"

    agent = factory.build_strix_agent(is_root=False, extra_tools=list(EVM_TOOLS))
    names = [t.name for t in agent.tools]
    assert len(names) == len(set(names))
    for tool in EVM_TOOLS:
        assert tool.name in names


@pytest.mark.asyncio
async def test_helper_uploaded_once_per_session() -> None:
    session_a = FakeSandboxSession()
    session_b = FakeSandboxSession()

    res1 = await _invoke(evm_fork, {"action": "status"}, session=session_a)
    res2 = await _invoke(
        evm_call,
        {"to": VALID_ADDR, "signature": "totalSupply()(uint256)"},
        session=session_a,
    )
    res3 = await _invoke(evm_fork, {"action": "status"}, session=session_b)

    assert res1["ok"] is True
    assert res2["ok"] is True
    assert res3["ok"] is True
    assert len(session_a.writes) == 1
    assert session_a.writes[0][0] == Path("/workspace/evm/.helper/strix_evm_helper.py")
    assert session_a.writes[0][1] == b"# fake sandbox helper\n"
    assert len(session_b.writes) == 1
    assert len(session_a.execs) == 2
    assert len(session_b.execs) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool", "args"),
    [
        (evm_fork, {"action": "status"}),
        (evm_inspect_contract, {"address": VALID_ADDR}),
        (evm_call, {"to": VALID_ADDR, "signature": "owner()(address)"}),
        (evm_address_privileges, {"address": VALID_ADDR}),
        (evm_decode, {"data": "0x06fdde03"}),
        (evm_simulate, {"from_address": VALID_ADDR, "to": VALID_ADDR_2}),
        (evm_fetch_source, {"address": VALID_ADDR, "chain_id": 1}),
        (evm_slither, {"path": "/workspace/contracts"}),
        (evm_forge_poc, {"name": "ExploitTest", "test_source": "contract T {}"}),
    ],
)
async def test_missing_sandbox_session_returns_error(
    tool: FunctionTool,
    args: dict[str, Any],
) -> None:
    result = await _invoke(tool, args, session=None)
    assert result["ok"] is False
    assert "sandbox_session" in result["error"]


@pytest.mark.asyncio
async def test_evm_fork_commands_and_payloads() -> None:
    session = FakeSandboxSession()

    await _invoke(
        evm_fork,
        {
            "action": "start",
            "rpc_url": "https://eth.example.com/rpc",
            "block": 19_000_000,
            "chain_id": 1,
            "name": "mainnet-1",
        },
        session=session,
    )
    assert session.last_helper_call() == (
        "fork_start",
        {
            "name": "mainnet-1",
            "rpc_url": "https://eth.example.com/rpc",
            "block": 19_000_000,
            "chain_id": 1,
        },
    )

    await _invoke(evm_fork, {"action": "status"}, session=session)
    assert session.last_helper_call() == ("fork_status", {})

    await _invoke(evm_fork, {"action": "reset", "name": "mainnet-1", "block": 123}, session=session)
    assert session.last_helper_call() == ("fork_reset", {"name": "mainnet-1", "block": 123})

    await _invoke(evm_fork, {"action": "stop", "name": "mainnet-1"}, session=session)
    assert session.last_helper_call() == ("fork_stop", {"name": "mainnet-1"})


@pytest.mark.asyncio
async def test_evm_inspect_contract_with_and_without_storage_slots() -> None:
    session = FakeSandboxSession(
        responses={
            "inspect": FakeExecResult(
                stdout=json.dumps({"ok": True, "is_contract": True, "code_size": 1200}).encode()
            ),
            "storage": FakeExecResult(
                stdout=json.dumps({"ok": True, "slots": {"0x0": "0x01", "1": "0x02"}}).encode()
            ),
        }
    )

    no_slots = await _invoke(
        evm_inspect_contract,
        {"address": VALID_ADDR, "rpc": "fork:custom"},
        session=session,
    )
    assert no_slots == {"ok": True, "is_contract": True, "code_size": 1200}
    assert len(session.execs) == 1
    assert session.last_helper_call() == ("inspect", {"rpc": "fork:custom", "address": VALID_ADDR})

    with_slots = await _invoke(
        evm_inspect_contract,
        {"address": VALID_ADDR, "rpc": "https://rpc.example.com", "storage_slots": ["0x0", "1"]},
        session=session,
    )
    assert with_slots["ok"] is True
    assert with_slots["storage"] == {"0x0": "0x01", "1": "0x02"}
    assert len(session.execs) == 3
    assert session.last_helper_call() == (
        "storage",
        {"rpc": "https://rpc.example.com", "address": VALID_ADDR, "slots": ["0x0", "1"]},
    )


@pytest.mark.asyncio
async def test_evm_call_and_decode_and_simulate_and_forge_poc_payloads() -> None:
    session = FakeSandboxSession()

    await _invoke(
        evm_call,
        {
            "to": VALID_ADDR,
            "signature": "balanceOf(address)(uint256)",
            "args": [VALID_ADDR_2],
            "rpc": "fork",
            "block": "19000000",
        },
        session=session,
    )
    assert session.last_helper_call() == (
        "call",
        {
            "rpc": "fork",
            "to": VALID_ADDR,
            "signature": "balanceOf(address)(uint256)",
            "args": [VALID_ADDR_2],
            "block": "19000000",
        },
    )

    await _invoke(
        evm_decode,
        {"data": "0xa9059cbb0000", "signature": "transfer(address,uint256)"},
        session=session,
    )
    assert session.last_helper_call() == (
        "decode_calldata",
        {"data": "0xa9059cbb0000", "signature": "transfer(address,uint256)"},
    )

    await _invoke(
        evm_decode,
        {"tx_hash": VALID_TX_HASH, "rpc": "https://rpc.example.com"},
        session=session,
    )
    assert session.last_helper_call() == (
        "decode_tx",
        {"rpc": "https://rpc.example.com", "tx_hash": VALID_TX_HASH},
    )

    await _invoke(
        evm_simulate,
        {
            "from_address": VALID_ADDR,
            "to": VALID_ADDR_2,
            "signature": "withdraw(uint256)",
            "args": ["100"],
            "value": "0",
            "watch_tokens": [VALID_ADDR_MIXED],
            "watch_accounts": [VALID_ADDR_2],
            "revert_after": True,
            "trace": True,
            "fork": "poc_fork",
        },
        session=session,
    )
    assert session.last_helper_call() == (
        "simulate",
        {
            "fork": "poc_fork",
            "from": VALID_ADDR,
            "to": VALID_ADDR_2,
            "signature": "withdraw(uint256)",
            "args": ["100"],
            "value": "0",
            "watch_tokens": [VALID_ADDR_MIXED],
            "watch_accounts": [VALID_ADDR_2],
            "revert_after": True,
            "trace": True,
            "fund_gas": True,
        },
    )

    await _invoke(
        evm_forge_poc,
        {
            "name": "VaultDrain_01",
            "test_source": "contract VaultDrain_01 {}",
            "fork": "poc_fork",
            "match_test": "testDrain",
        },
        session=session,
    )
    assert session.last_helper_call() == (
        "forge_poc",
        {
            "fork": "poc_fork",
            "name": "VaultDrain_01",
            "test_source": "contract VaultDrain_01 {}",
            "verbosity": 3,
            "match_test": "testDrain",
        },
    )


@pytest.mark.asyncio
async def test_input_validation_errors_reject_before_exec() -> None:
    session = FakeSandboxSession()

    bad_cases: list[tuple[FunctionTool, dict[str, Any], str]] = [
        (evm_inspect_contract, {"address": "0x1234"}, "address"),
        (evm_call, {"to": "not-an-address", "signature": "f()"}, "to"),
        (evm_call, {"to": VALID_ADDR, "signature": "f()", "rpc": "ftp://rpc.local"}, "rpc"),
        (evm_call, {"to": VALID_ADDR, "signature": "f()", "rpc": "fork:../bad"}, "rpc"),
        (evm_fork, {"action": "start", "rpc_url": "ws://rpc.local"}, "rpc_url"),
        (evm_fork, {"action": "stop", "name": "bad name"}, "name"),
        (evm_decode, {"tx_hash": "0x1234"}, "tx_hash"),
        (evm_decode, {"data": "0x1234", "tx_hash": VALID_TX_HASH}, "exactly one"),
        (evm_decode, {}, "exactly one"),
        (evm_decode, {"data": "not-hex"}, "data"),
        (
            evm_simulate,
            {"from_address": VALID_ADDR, "to": VALID_ADDR_2, "fork": "https://eth.example.com"},
            "fork",
        ),
        (
            evm_simulate,
            {"from_address": "bad", "to": VALID_ADDR_2},
            "from_address",
        ),
        (
            evm_simulate,
            {
                "from_address": VALID_ADDR,
                "to": VALID_ADDR_2,
                "signature": "foo()",
                "data": "0x1234",
            },
            "not both",
        ),
        (evm_forge_poc, {"name": "../evil", "test_source": "contract X {}"}, "name"),
        (evm_forge_poc, {"name": "bad-hyphen", "test_source": "contract X {}"}, "name"),
        (
            evm_forge_poc,
            {
                "name": "ValidName",
                "test_source": "contract X {}",
                "fork": "https://eth.example.com",
            },
            "fork",
        ),
        (evm_fetch_source, {"address": "0xdead", "chain_id": 1}, "address"),
        (evm_fetch_source, {"address": VALID_ADDR, "chain_id": 0}, "chain_id"),
        (evm_slither, {}, "path"),
        (evm_slither, {"address": VALID_ADDR, "chain_id": 0}, "chain_id"),
        (evm_slither, {"address": "0xbad", "chain_id": 1}, "address"),
        (evm_address_privileges, {"address": VALID_ADDR, "contracts": ["0xbad"]}, "contracts[0]"),
    ]

    for tool, args, expected_substring in bad_cases:
        res = await _invoke(tool, args, session=session)
        assert res["ok"] is False, f"Expected failure for {tool.name}({args})"
        assert expected_substring in res["error"].lower(), (
            f"Expected {expected_substring!r} in {res['error']!r}"
        )

    assert session.execs == []
    assert session.writes == []


@pytest.mark.asyncio
async def test_privileges_forwards_graph_edges_to_record_asset_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_calls: list[dict[str, Any]] = []

    def fake_record_asset_entry(
        kind: str,
        value: str,
        source: str,
        details: str = "",
        user: str = "",
        linked_to: list[str] | None = None,
        key_material_recoverable: bool = False,
        recorded_by: str | None = None,
    ) -> dict[str, Any]:
        entry = {
            "kind": kind,
            "value": value,
            "source": source,
            "details": details,
            "user": user,
            "linked_to": linked_to,
            "key_material_recoverable": key_material_recoverable,
            "recorded_by": recorded_by,
        }
        recorded_calls.append(entry)
        return {"ok": True, "entry_id": f"e{len(recorded_calls)}"}

    fake_pkg = types.ModuleType("strix.tools.web3_assets")
    fake_mod = types.ModuleType("strix.tools.web3_assets.tools")
    fake_mod.record_asset_entry = fake_record_asset_entry  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "strix.tools.web3_assets", fake_pkg)
    monkeypatch.setitem(sys.modules, "strix.tools.web3_assets.tools", fake_mod)

    priv_response = {
        "ok": True,
        "graph": {
            "address": VALID_ADDR,
            "edges": [
                {"kind": "owner", "contract": VALID_ADDR_2, "detail": "Ownable.owner()"},
                {"kind": "role", "contract": VALID_ADDR_2, "detail": "MINTER_ROLE"},
            ],
        },
    }
    session = FakeSandboxSession(
        responses={"privileges": FakeExecResult(stdout=json.dumps(priv_response).encode())}
    )
    coordinator = types.SimpleNamespace(names={"agent-7": "evm-auditor"})

    result = await _invoke(
        evm_address_privileges,
        {
            "address": VALID_ADDR,
            "rpc": "fork",
            "from_block": 100,
            "to_block": "latest",
            "contracts": [VALID_ADDR_2],
            "tokens": [VALID_ADDR_MIXED],
        },
        session=session,
        extra_context={"agent_id": "agent-7", "coordinator": coordinator},
    )

    assert result == priv_response
    assert session.last_helper_call() == (
        "privileges",
        {
            "rpc": "fork",
            "address": VALID_ADDR,
            "from_block": 100,
            "to_block": "latest",
            "contracts": [VALID_ADDR_2],
            "tokens": [VALID_ADDR_MIXED],
        },
    )
    assert len(recorded_calls) == 2
    assert recorded_calls[0]["kind"] == "privilege"
    assert recorded_calls[0]["source"] == "evm_address_privileges"
    assert recorded_calls[0]["linked_to"] == [VALID_ADDR]
    assert recorded_calls[0]["recorded_by"] == "evm-auditor"
    assert VALID_ADDR_2 in recorded_calls[0]["value"]
    assert "owner" in recorded_calls[0]["details"]
    assert recorded_calls[1]["kind"] == "privilege"
    assert "MINTER_ROLE" in recorded_calls[1]["value"]
    assert "MINTER_ROLE" in recorded_calls[1]["details"]


@pytest.mark.asyncio
async def test_privileges_error_does_not_record_edges(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    def fake_record_asset_entry(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"ok": True}

    fake_pkg = types.ModuleType("strix.tools.web3_assets")
    fake_mod = types.ModuleType("strix.tools.web3_assets.tools")
    fake_mod.record_asset_entry = fake_record_asset_entry  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "strix.tools.web3_assets", fake_pkg)
    monkeypatch.setitem(sys.modules, "strix.tools.web3_assets.tools", fake_mod)

    session = FakeSandboxSession(
        responses={
            "privileges": FakeExecResult(
                stdout=json.dumps({"ok": False, "error": "rpc failed"}).encode()
            )
        }
    )
    result = await _invoke(evm_address_privileges, {"address": VALID_ADDR}, session=session)
    assert result["ok"] is False
    assert called is False


@pytest.mark.asyncio
async def test_slither_resolves_staged_path_from_address_and_chain_id() -> None:
    session = FakeSandboxSession(
        responses={
            "slither": FakeExecResult(stdout=json.dumps({"ok": True, "findings": []}).encode())
        }
    )

    by_addr = await _invoke(
        evm_slither,
        {"address": VALID_ADDR_MIXED, "chain_id": 10},
        session=session,
    )
    assert by_addr["ok"] is True
    assert session.last_helper_call() == (
        "slither",
        {"path": f"/workspace/evm/sources/10/{VALID_ADDR_MIXED.lower()}"},
    )

    by_path = await _invoke(
        evm_slither,
        {"path": "/workspace/target-contracts"},
        session=session,
    )
    assert by_path["ok"] is True
    assert session.last_helper_call() == ("slither", {"path": "/workspace/target-contracts"})


@pytest.mark.asyncio
async def test_evm_fetch_source_delegates_to_source_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[tuple[Any, str, int]] = []

    async def fake_fetch_and_stage_source(
        session: Any,
        address: str,
        chain_id: int,
    ) -> dict[str, Any]:
        captured.append((session, address, chain_id))
        return {
            "dir": f"/workspace/evm/sources/{chain_id}/{address.lower()}",
            "name": "Vault",
            "file_count": 3,
        }

    fake_mod = types.ModuleType("strix.tools.evm.source")
    fake_mod.fetch_and_stage_source = fake_fetch_and_stage_source  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "strix.tools.evm.source", fake_mod)

    session = FakeSandboxSession()
    result = await _invoke(
        evm_fetch_source,
        {"address": VALID_ADDR_MIXED, "chain_id": 1},
        session=session,
    )

    assert result["name"] == "Vault"
    assert result["file_count"] == 3
    assert captured == [(session, VALID_ADDR_MIXED, 1)]
    assert session.writes == []
    assert session.execs == []


@pytest.mark.asyncio
async def test_helper_crash_returns_error_json_with_stderr_tail() -> None:
    session = FakeSandboxSession(
        responses={
            "call": FakeExecResult(
                stdout=b"",
                stderr=b"Traceback: boom",
                exit_code=1,
            )
        }
    )
    result = await _invoke(
        evm_call,
        {"to": VALID_ADDR, "signature": "owner()(address)"},
        session=session,
    )
    assert result["ok"] is False
    assert "exit" in result["error"].lower()
    assert "Traceback: boom" in result["stderr"]


def test_helper_path_is_inside_the_sandbox_workspace() -> None:
    # Sandbox sessions reject writes outside the workspace root ("manifest path must
    # be relative"); a /tmp helper path made every evm_* tool fail in a real scan.
    from agents.sandbox.manifest import Manifest  # noqa: PLC0415

    from strix.runtime import session_manager  # noqa: PLC0415
    from strix.tools.evm import tools as evm_tools  # noqa: PLC0415

    root = Path(session_manager._WORKSPACE_ROOT)
    helper = evm_tools._HELPER_REMOTE_PATH
    assert Manifest._normalize_in_workspace_path(root, helper) == helper
