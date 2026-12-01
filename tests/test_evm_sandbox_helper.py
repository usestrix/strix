"""Unit tests for ``strix/tools/evm/sandbox_helper.py`` (offline, no foundry required)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest


if TYPE_CHECKING:
    from collections.abc import Sequence
    from types import ModuleType


_HELPER_PATH = Path(__file__).resolve().parents[1] / "strix" / "tools" / "evm" / "sandbox_helper.py"


def _load_helper() -> ModuleType:
    spec = importlib.util.spec_from_file_location("strix_evm_sandbox_helper", _HELPER_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


helper = _load_helper()

ADDR_USER = "0x1111111111111111111111111111111111111111"
ADDR_SPENDER = "0x2222222222222222222222222222222222222222"
ADDR_OWNER = "0x3333333333333333333333333333333333333333"
ADDR_ERC20 = "0x4444444444444444444444444444444444444444"
ADDR_NFT = "0x5555555555555555555555555555555555555555"
ADDR_VAULT = "0x6666666666666666666666666666666666666666"
ADDR_PROXY = "0x7777777777777777777777777777777777777777"
ADDR_ADMIN = "0x8888888888888888888888888888888888888888"
ADDR_IMPL = "0x9999999999999999999999999999999999999999"
ADDR_WATCH = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

MINTER_ROLE_HASH = "0x9f2df0fed2c77648de5860a4cc508cd0818c85b8b8a1ab4ceeef8d981c8956a6"
PERMIT2_APPROVAL_T0 = "0xc6a377bfc4eb120024a8ac08eef205be16b817020812c73223e81d1bdb9708ec"
PERMIT2_PERMIT_T0 = "0x234c694a47e5c627e96d4a509c8e18cf904970492f4c3f9d5f94d0c7e8b12345"


def _completed(
    argv: Sequence[str],
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=list(argv), returncode=returncode, stdout=stdout, stderr=stderr
    )


def _pad(addr: str) -> str:
    return "0x" + "0" * 24 + addr.lower()[2:]


def _write_fork_record(state_dir: Path, name: str = "default", port: int = 8545) -> None:
    forks_dir = state_dir / "forks"
    forks_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "name": name,
        "port": port,
        "pid": 999999,
        "rpc_url_redacted": "https://eth.example.invalid/\u2026",
        "block": 20_000_000,
        "chain_id": 1,
        "started_at": "2026-01-01T00:00:00+00:00",
    }
    (forks_dir / f"{name}.json").write_text(json.dumps(record), encoding="utf-8")


def _always_live_rpc(_url: str, method: str, _params: Sequence[Any] | None = None) -> Any:
    if method == "eth_blockNumber":
        return "0x10"
    if method == "eth_chainId":
        return "0x1"
    return None


@pytest.fixture(autouse=True)
def isolated_state_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(helper.STATE_DIR_ENV, str(tmp_path / "state"))
    monkeypatch.setenv(helper.POC_DIR_ENV, str(tmp_path / "poc"))
    helper._KECCAK_CACHE.clear()


# ---------------------------------------------------------------------------
# Command dispatch and JSON output contract
# ---------------------------------------------------------------------------


def test_main_unknown_command_json_contract(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = helper.main(["no_such_cmd", "{}"])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert "unknown command" in payload["error"]


def test_main_invalid_json_args_returns_ok_false(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = helper.main(["fork_status", "{not-json"])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert "invalid JSON" in payload["error"]


def test_main_non_object_json_args_returns_ok_false(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = helper.main(["fork_status", "[]"])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert "object" in payload["error"]


def test_main_success_prints_single_json_object(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = helper.main(["fork_status", "{}"])
    assert exit_code == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert json.loads(lines[0]) == {"ok": True, "forks": []}


# ---------------------------------------------------------------------------
# URL redaction and fork lifecycle
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "https://eth-mainnet.g.alchemy.com/v2/demo_key_123",
            "https://eth-mainnet.g.alchemy.com/\u2026",
        ),
        (
            "https://rpc.example.com:8545/key?auth=abc#frag",
            "https://rpc.example.com:8545/\u2026",
        ),
        ("https://user:pw@rpc.example.com/v1/abc", "https://rpc.example.com/\u2026"),
        ("https://rpc.example.com?apikey=xyz", "https://rpc.example.com/\u2026"),
        ("http://127.0.0.1:8545", "http://127.0.0.1:8545"),
        ("http://127.0.0.1:8545/", "http://127.0.0.1:8545"),
        ("", ""),
    ],
)
def test_url_redaction(raw: str, expected: str) -> None:
    assert helper.redact_url(raw) == expected


def test_fork_start_never_writes_unredacted_url_to_record_or_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    upstream_url = "https://eth-mainnet.g.alchemy.com/v2/PRIVATE_KEY_98765"

    def fake_spawn(argv: Sequence[str], _log_path: Path) -> int:
        assert "--fork-url" in argv
        assert upstream_url in argv
        return 42424

    monkeypatch.setattr(helper, "_spawn", fake_spawn)
    monkeypatch.setattr(helper, "_rpc", _always_live_rpc)

    res = helper.dispatch("fork_start", {"rpc_url": upstream_url, "port": 8550, "name": "main"})
    assert res["ok"] is True
    assert "PRIVATE_KEY_98765" not in json.dumps(res)

    rec_text = (tmp_path / "state" / "forks" / "main.json").read_text(encoding="utf-8")
    assert "PRIVATE_KEY_98765" not in rec_text
    assert json.loads(rec_text)["rpc_url_redacted"] == "https://eth-mainnet.g.alchemy.com/\u2026"


def test_fork_status_reset_and_stop(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    state = tmp_path / "state"
    _write_fork_record(state, name="main", port=8547)
    (state / "forks" / ".main.upstream").write_text(
        "https://eth.example.invalid/v2/key", encoding="utf-8"
    )

    reset_calls: list[list[Any]] = []
    killed_pids: list[int] = []

    def fake_rpc(_url: str, method: str, params: Sequence[Any] | None = None) -> Any:
        if method == "eth_blockNumber":
            return "0x20"
        if method == "anvil_reset":
            reset_calls.append(list(params or []))
            return True
        raise AssertionError(f"unexpected rpc: {method}")

    monkeypatch.setattr(helper, "_rpc", fake_rpc)
    monkeypatch.setattr(helper, "_terminate_pid", killed_pids.append)

    status = helper.dispatch("fork_status", {})
    assert status["ok"] is True
    assert status["forks"] == [
        {"name": "main", "url": "http://127.0.0.1:8547", "block_number": 32, "alive": True}
    ]

    reset_res = helper.dispatch("fork_reset", {"name": "main", "block": 21_000_000})
    assert reset_res["ok"] is True
    assert reset_calls == [
        [{"forking": {"jsonRpcUrl": "https://eth.example.invalid/v2/key", "blockNumber": 21000000}}]
    ]

    stop_res = helper.dispatch("fork_stop", {"name": "main"})
    assert stop_res == {"ok": True, "name": "main", "stopped": True}
    assert killed_pids == [999999]
    assert not (state / "forks" / "main.json").exists()
    assert not (state / "forks" / ".main.upstream").exists()


# ---------------------------------------------------------------------------
# RPC resolution & safety refusals
# ---------------------------------------------------------------------------


def test_rpc_resolution_fork_named_and_url(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    state = tmp_path / "state"
    _write_fork_record(state, name="default", port=8545)
    _write_fork_record(state, name="arb", port=8546)
    monkeypatch.setattr(helper, "_rpc", _always_live_rpc)

    assert helper._resolve_rpc("fork") == "http://127.0.0.1:8545"
    assert helper._resolve_rpc("fork:arb") == "http://127.0.0.1:8546"
    assert helper._resolve_rpc("https://rpc.example.invalid/v1") == "https://rpc.example.invalid/v1"


@pytest.mark.parametrize(
    ("cmd", "payload"),
    [
        (
            "simulate",
            {
                "fork": "https://eth.example.invalid/v2/key",
                "from": ADDR_USER,
                "to": ADDR_SPENDER,
            },
        ),
        (
            "simulate",
            {
                "rpc": "https://eth.example.invalid/v2/key",
                "from": ADDR_USER,
                "to": ADDR_SPENDER,
            },
        ),
        (
            "forge_poc",
            {
                "fork": "https://eth.example.invalid/v2/key",
                "name": "ExploitTest",
                "test_source": "contract T {}",
            },
        ),
        (
            "forge_poc",
            {
                "rpc": "http://10.0.0.5:8545",
                "name": "ExploitTest",
                "test_source": "contract T {}",
            },
        ),
    ],
)
def test_non_fork_refused_for_simulate_and_forge_poc(cmd: str, payload: dict[str, Any]) -> None:
    res = helper.dispatch(cmd, payload)
    assert res["ok"] is False
    assert "refused" in res["error"].lower()


def test_simulate_refused_when_fork_missing() -> None:
    res = helper.dispatch(
        "simulate",
        {"fork": "nonexistent", "from": ADDR_USER, "to": ADDR_SPENDER, "value": "1"},
    )
    assert res["ok"] is False
    assert "does not exist" in res["error"]


# ---------------------------------------------------------------------------
# Log-span halving on range errors
# ---------------------------------------------------------------------------


def test_log_scanner_halves_span_on_range_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_ranges: list[tuple[int, int]] = []

    def fake_rpc(_url: str, method: str, params: Sequence[Any] | None = None) -> Any:
        assert method == "eth_getLogs"
        assert params is not None
        flt = params[0]
        start = int(flt["fromBlock"], 16)
        end = int(flt["toBlock"], 16)
        seen_ranges.append((start, end))
        if end - start + 1 > 25:
            raise helper.RpcError("query returned more than 10000 results: block range limit")
        return [{"address": ADDR_ERC20, "blockNumber": hex(start)}]

    monkeypatch.setattr(helper, "_rpc", fake_rpc)

    scanner = helper._LogScanner(
        "http://127.0.0.1:8545", from_block=0, to_block=99, max_log_span=100
    )
    logs = scanner.fetch([helper.TOPIC_APPROVAL])

    assert seen_ranges == [
        (0, 99),
        (0, 49),
        (0, 24),
        (25, 49),
        (50, 74),
        (75, 99),
    ]
    assert len(logs) == 4
    assert scanner.summary() == {"from": 0, "to": 99, "chunks": 4, "truncated": False}


# ---------------------------------------------------------------------------
# Privileges graph assembly
# ---------------------------------------------------------------------------


def _fake_privileges_logs(flt: dict[str, Any]) -> list[dict[str, Any]]:
    topics = flt["topics"]
    if isinstance(topics[0], list) and helper.TOPIC_APPROVAL in topics[0]:
        if len(topics) == 2 and topics[1] == _pad(ADDR_USER):
            return [
                {
                    "address": ADDR_ERC20,
                    "topics": [helper.TOPIC_APPROVAL, _pad(ADDR_USER), _pad(ADDR_SPENDER)],
                },
                {
                    "address": ADDR_NFT,
                    "topics": [helper.TOPIC_APPROVAL_FOR_ALL, _pad(ADDR_USER), _pad(ADDR_SPENDER)],
                },
            ]
        if len(topics) == 3 and topics[2] == _pad(ADDR_USER):
            return [
                {
                    "address": ADDR_ERC20,
                    "topics": [helper.TOPIC_APPROVAL, _pad(ADDR_OWNER), _pad(ADDR_USER)],
                }
            ]
    if flt.get("address") == helper.PERMIT2_ADDRESS and len(topics) == 2:
        return [
            {
                "address": helper.PERMIT2_ADDRESS,
                "topics": [
                    PERMIT2_APPROVAL_T0,
                    _pad(ADDR_USER),
                    _pad(ADDR_ERC20),
                    _pad(ADDR_SPENDER),
                ],
            },
            {
                "address": helper.PERMIT2_ADDRESS,
                "topics": [
                    PERMIT2_PERMIT_T0,
                    _pad(ADDR_USER),
                    _pad(ADDR_NFT),
                    _pad(ADDR_SPENDER),
                ],
            },
        ]
    if topics[0] == helper.TOPIC_ROLE_GRANTED:
        return [
            {
                "address": ADDR_VAULT,
                "topics": [helper.TOPIC_ROLE_GRANTED, MINTER_ROLE_HASH, _pad(ADDR_USER)],
            }
        ]
    if topics[0] == helper.TOPIC_OWNERSHIP_TRANSFERRED:
        return [
            {
                "address": ADDR_VAULT,
                "topics": [helper.TOPIC_OWNERSHIP_TRANSFERRED, _pad(ADDR_OWNER), _pad(ADDR_USER)],
            },
            {
                "address": ADDR_NFT,
                "topics": [helper.TOPIC_OWNERSHIP_TRANSFERRED, _pad(ADDR_OWNER), _pad(ADDR_USER)],
            },
        ]
    return []


def _fake_privileges_rpc(_url: str, method: str, params: Sequence[Any] | None = None) -> Any:
    if method == "eth_blockNumber":
        return "0x64"
    if method == "eth_getBlockByNumber":
        return {"timestamp": hex(1_800_000_000)}
    if method == "eth_getStorageAt":
        assert params is not None
        if params[0] == ADDR_PROXY and params[1] == helper.EIP1967_ADMIN_SLOT:
            return _pad(ADDR_ADMIN)
        return helper.ZERO_BYTES32
    if method == "eth_getLogs":
        assert params is not None
        return _fake_privileges_logs(params[0])
    raise AssertionError(f"unexpected rpc: {method}")


def _fake_privileges_cast_call(
    argv: Sequence[str], to: str, sig: str, cargs: list[str]
) -> subprocess.CompletedProcess[str]:
    outputs: dict[tuple[str, str, tuple[str, ...]], str] = {
        (ADDR_ERC20, "allowance(address,address)(uint256)", (ADDR_USER, ADDR_SPENDER)): (
            "5000000 [5e6]\n"
        ),
        (ADDR_ERC20, "allowance(address,address)(uint256)", (ADDR_OWNER, ADDR_USER)): "1000\n",
        (ADDR_NFT, "isApprovedForAll(address,address)(bool)", (ADDR_USER, ADDR_SPENDER)): "true\n",
        (
            helper.PERMIT2_ADDRESS,
            "allowance(address,address,address)(uint160,uint48,uint48)",
            (ADDR_USER, ADDR_ERC20, ADDR_SPENDER),
        ): "9999\n1900000000\n1\n",
        (
            helper.PERMIT2_ADDRESS,
            "allowance(address,address,address)(uint160,uint48,uint48)",
            (ADDR_USER, ADDR_NFT, ADDR_SPENDER),
        ): "9999\n1700000000\n0\n",
        (ADDR_VAULT, "hasRole(bytes32,address)(bool)", (MINTER_ROLE_HASH, ADDR_USER)): "true\n",
        (ADDR_VAULT, "owner()(address)", ()): ADDR_USER + "\n",
        (ADDR_ADMIN, "owner()(address)", ()): ADDR_USER + "\n",
        (ADDR_NFT, "owner()(address)", ()): ADDR_OWNER + "\n",
        (ADDR_PROXY, "owner()(address)", ()): ADDR_OWNER + "\n",
        (ADDR_PROXY, "getOwners()(address[])", ()): f"[{ADDR_USER}, {ADDR_OWNER}]\n",
        (ADDR_PROXY, "isModuleEnabled(address)(bool)", (ADDR_USER,)): "true\n",
        (ADDR_ERC20, "balanceOf(address)(uint256)", (ADDR_USER,)): "123456\n",
    }
    key = (to, sig, tuple(cargs))
    if key in outputs:
        return _completed(argv, stdout=outputs[key])
    if sig == "allowance(address,address)(uint256)":
        return _completed(argv, stdout="0\n")
    if sig == "hasRole(bytes32,address)(bool)":
        return _completed(argv, stdout="false\n")
    return _completed(argv, stderr="revert", returncode=1)


def test_privileges_graph_assembly(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _write_fork_record(tmp_path / "state", name="default", port=8545)

    def fake_run(
        argv: Sequence[str], _timeout: float = 60.0, *, cwd: str | Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        _ = cwd
        if argv[:2] == ["cast", "keccak"]:
            known = {
                "Approval(address,address,address,uint160,uint48)": PERMIT2_APPROVAL_T0,
                "Permit(address,address,address,uint160,uint48,uint48)": PERMIT2_PERMIT_T0,
                "MINTER_ROLE": MINTER_ROLE_HASH,
            }
            digest = known.get(argv[2], "0x" + f"{abs(hash(argv[2])):064x}"[:64])
            return _completed(argv, stdout=digest + "\n")
        assert argv[:2] == ["cast", "call"]
        return _fake_privileges_cast_call(
            argv, argv[4].lower(), argv[5], [a.lower() for a in argv[6:]]
        )

    monkeypatch.setattr(helper, "_rpc", _fake_privileges_rpc)
    monkeypatch.setattr(helper, "_run", fake_run)

    res = helper.dispatch(
        "privileges",
        {
            "rpc": "fork",
            "address": ADDR_USER,
            "from_block": 0,
            "to_block": 100,
            "contracts": [ADDR_PROXY],
            "tokens": [ADDR_ERC20],
        },
    )
    assert res["ok"] is True
    assert len(res["approvals_granted"]) == 2
    assert len(res["approvals_received"]) == 1
    assert res["approvals_received"][0]["allowance"] == "1000"
    assert len(res["permit2"]) == 1
    assert res["permit2"][0]["token"] == ADDR_ERC20
    assert res["roles"] == [
        {"contract": ADDR_VAULT, "role": MINTER_ROLE_HASH, "name": "MINTER_ROLE"}
    ]
    assert res["ownerships"] == [{"contract": ADDR_VAULT, "owner": ADDR_USER}]
    assert res["tokens"][0]["balance"] == "123456"

    edge_kinds = {edge["kind"] for edge in res["graph"]["edges"]}
    assert {
        "approval_granted",
        "approval_received",
        "permit2",
        "role",
        "owner",
        "safe_owner",
        "safe_module",
        "proxy_admin",
    }.issubset(edge_kinds)


# ---------------------------------------------------------------------------
# Simulate diff computation, gas funding, snapshot/revert, trace
# ---------------------------------------------------------------------------


def test_simulate_diff_gas_funding_and_revert(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _write_fork_record(tmp_path / "state", name="default", port=8545)

    rpc_calls: list[str] = []
    state = {"sent": False}
    eth_before = {ADDR_USER: 10_000_000_000_000_000, ADDR_SPENDER: 2_000_000_000_000_000_000}
    eth_after = {ADDR_USER: 759_000_000_000_000_000, ADDR_SPENDER: 2_250_000_000_000_000_000}
    erc20_before = {ADDR_USER: "10000000"}
    erc20_after = {ADDR_USER: "7500000", ADDR_WATCH: "2500000"}

    def fake_rpc(_url: str, method: str, params: Sequence[Any] | None = None) -> Any:
        rpc_calls.append(method)
        if method == "eth_blockNumber":
            return "0x10"
        if method == "eth_getBalance":
            assert params is not None
            table = eth_after if state["sent"] else eth_before
            return hex(table.get(str(params[0]).lower(), 0))
        if method == "evm_snapshot":
            return "0xsnap1"
        return True

    def fake_run(
        argv: Sequence[str], _timeout: float = 60.0, *, cwd: str | Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        _ = cwd
        if argv[:2] == ["cast", "call"]:
            if argv[5] == "decimals()(uint8)":
                return _completed(argv, stdout="6\n")
            table = erc20_after if state["sent"] else erc20_before
            return _completed(argv, stdout=table.get(argv[6].lower(), "0") + "\n")
        if argv[:2] == ["cast", "send"]:
            assert "--unlocked" in argv
            assert "http://127.0.0.1:8545" in argv
            state["sent"] = True
            receipt = {
                "transactionHash": "0x" + "ab" * 32,
                "status": "0x1",
                "gasUsed": "0x5208",
                "logs": [{"address": ADDR_ERC20}],
            }
            return _completed(argv, stdout=json.dumps(receipt))
        if argv[:2] == ["cast", "run"]:
            return _completed(argv, stdout="TRACE_LINE\n" * 1000)
        raise AssertionError(f"unexpected run: {argv}")

    monkeypatch.setattr(helper, "_rpc", fake_rpc)
    monkeypatch.setattr(helper, "_run", fake_run)

    res = helper.dispatch(
        "simulate",
        {
            "fork": "default",
            "from": ADDR_USER,
            "to": ADDR_SPENDER,
            "value": "250000000000000000",
            "watch_tokens": [ADDR_ERC20],
            "watch_accounts": [ADDR_WATCH],
            "revert_after": True,
            "trace": True,
        },
    )
    assert res["ok"] is True
    assert res["gas_funded"] is True
    assert res["reverted_after"] is True
    assert res["logs_count"] == 1
    assert res["diff"][ADDR_SPENDER]["ETH"]["delta"] == "0.25"
    assert res["diff"][ADDR_USER][ADDR_ERC20]["delta"] == "-2.5"
    assert res["diff"][ADDR_WATCH][ADDR_ERC20]["delta"] == "2.5"
    assert len(res["trace"]) == helper.TRACE_TAIL_CHARS
    assert {
        "evm_snapshot",
        "anvil_impersonateAccount",
        "anvil_setBalance",
        "anvil_stopImpersonatingAccount",
        "evm_revert",
    }.issubset(set(rpc_calls))


# ---------------------------------------------------------------------------
# forge_poc name validation and fallback
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "../escape",
        "foo/bar",
        "foo.t.sol",
        "bad-dash",
        "has space",
        "a" * 65,
    ],
)
def test_forge_poc_rejects_invalid_names(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_name: str
) -> None:
    _write_fork_record(tmp_path / "state", name="default", port=8545)
    monkeypatch.setattr(helper, "_rpc", _always_live_rpc)
    res = helper.dispatch(
        "forge_poc",
        {"fork": "default", "name": bad_name, "test_source": "contract T {}"},
    )
    assert res["ok"] is False
    assert "name" in res["error"].lower()


def test_forge_poc_runs_and_falls_back_when_init_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _write_fork_record(tmp_path / "state", name="default", port=8545)
    monkeypatch.setattr(helper, "_rpc", _always_live_rpc)

    seen_cmds: list[list[str]] = []

    def fake_run(
        argv: Sequence[str], _timeout: float = 60.0, *, cwd: str | Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        _ = cwd
        seen_cmds.append(list(argv))
        if argv[:2] == ["forge", "init"]:
            return _completed(argv, stderr="offline", returncode=1)
        if argv[:2] == ["forge", "test"]:
            assert "--fork-url" in argv
            assert "http://127.0.0.1:8545" in argv
            assert "--match-path" in argv
            assert "test/DrainVault_1.t.sol" in argv
            assert "-vvvv" in argv
            return _completed(argv, stdout="[PASS] testDrain() (gas: 12345)\n")
        raise AssertionError(f"unexpected cmd: {argv}")

    monkeypatch.setattr(helper, "_run", fake_run)

    res = helper.dispatch(
        "forge_poc",
        {
            "fork": "default",
            "name": "DrainVault_1",
            "test_source": "// SPDX-License-Identifier: MIT\ncontract DrainVault_1 {}\n",
            "match_test": "testDrain",
            "verbosity": 4,
        },
    )
    assert res["ok"] is True
    assert res["passed"] is True
    assert res["exit_code"] == 0
    assert "forge-std unavailable" in res["warning"]
    assert (tmp_path / "poc" / "foundry.toml").exists()
    assert (tmp_path / "poc" / "test" / "DrainVault_1.t.sol").exists()
    assert len(seen_cmds) == 2


# ---------------------------------------------------------------------------
# Slither JSON summarization
# ---------------------------------------------------------------------------


def test_slither_summarizes_sorts_and_truncates(monkeypatch: pytest.MonkeyPatch) -> None:
    detectors: list[dict[str, Any]] = [
        {
            "check": "solc-version",
            "impact": "Informational",
            "confidence": "High",
            "description": "Old compiler version.",
            "elements": [
                {
                    "name": "pragma",
                    "source_mapping": {"filename_relative": "src/Vault.sol", "lines": [2, 3]},
                }
            ],
        },
        {
            "check": "reentrancy-eth",
            "impact": "High",
            "confidence": "Medium",
            "description": "X" * 450,
            "elements": [
                {
                    "name": "withdraw",
                    "source_mapping": {"filename_relative": "src/Vault.sol", "lines": [42]},
                }
            ],
        },
        {
            "check": "unchecked-transfer",
            "impact": "Medium",
            "confidence": "High",
            "description": "Return value ignored.",
            "elements": [],
        },
    ]
    detectors.extend(
        {
            "check": f"low-check-{idx}",
            "impact": "Low",
            "confidence": "Low",
            "description": f"Low issue {idx}",
            "elements": [],
        }
        for idx in range(65)
    )
    slither_fixture = json.dumps(
        {"success": True, "error": None, "results": {"detectors": detectors}}
    )

    def fake_run(
        argv: Sequence[str], _timeout: float = 60.0, *, cwd: str | Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        expected = [
            "slither",
            "/workspace/evm/src",
            "--json",
            "-",
            "--detect",
            "reentrancy-eth",
        ]
        assert argv == expected
        assert str(cwd) == "/workspace/evm/src"
        return _completed(argv, stdout=slither_fixture, returncode=255)

    monkeypatch.setattr(helper, "_run", fake_run)

    res = helper.dispatch(
        "slither",
        {"path": "/workspace/evm/src", "detectors": ["reentrancy-eth"]},
    )
    assert res["ok"] is True
    assert len(res["findings"]) == 60
    assert res["counts"] == {"Informational": 1, "High": 1, "Medium": 1, "Low": 65}
    assert res["findings"][0]["impact"] == "High"
    assert res["findings"][0]["check"] == "reentrancy-eth"
    assert len(res["findings"][0]["description"]) == 300
    assert res["findings"][0]["elements"] == ["withdraw@src/Vault.sol:42"]
    assert res["findings"][1]["impact"] == "Medium"
    assert res["findings"][2]["impact"] == "Low"


# ---------------------------------------------------------------------------
# Call, storage, inspect, decode_calldata, decode_tx
# ---------------------------------------------------------------------------


def test_call_and_storage_commands(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _write_fork_record(tmp_path / "state", name="default", port=8545)

    def fake_rpc(_url: str, method: str, params: Sequence[Any] | None = None) -> Any:
        if method == "eth_blockNumber":
            return "0x5"
        if method == "eth_getStorageAt":
            assert params is not None
            return "0x" + "00" * 31 + "2a"
        raise AssertionError(f"unexpected rpc: {method}")

    def fake_run(
        argv: Sequence[str], _timeout: float = 60.0, *, cwd: str | Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        _ = cwd
        assert argv[:4] == ["cast", "call", "--rpc-url", "http://127.0.0.1:8545"]
        return _completed(argv, stdout="42\n")

    monkeypatch.setattr(helper, "_rpc", fake_rpc)
    monkeypatch.setattr(helper, "_run", fake_run)

    call_res = helper.dispatch(
        "call",
        {
            "rpc": "fork",
            "to": ADDR_ERC20,
            "signature": "balanceOf(address)(uint256)",
            "args": [ADDR_USER],
        },
    )
    assert call_res == {"ok": True, "result": ["42"]}

    storage_res = helper.dispatch(
        "storage", {"rpc": "fork", "address": ADDR_ERC20, "slots": ["0x0"]}
    )
    assert storage_res == {
        "ok": True,
        "address": ADDR_ERC20,
        "slots": {"0x0": "0x" + "00" * 31 + "2a"},
    }


def test_inspect_proxy_safe_and_admin_owner(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _write_fork_record(tmp_path / "state", name="default", port=8545)

    def fake_rpc(_url: str, method: str, params: Sequence[Any] | None = None) -> Any:
        if method == "eth_blockNumber":
            return "0x5"
        if method == "eth_getCode":
            return "0x60806040"
        if method == "eth_getStorageAt":
            assert params is not None
            slot = params[1]
            slots = {
                helper.EIP1967_IMPL_SLOT: _pad(ADDR_IMPL),
                helper.EIP1967_ADMIN_SLOT: _pad(ADDR_ADMIN),
                "0x0": _pad(ADDR_VAULT),
            }
            return slots.get(slot, helper.ZERO_BYTES32)
        raise AssertionError(f"unexpected rpc: {method}")

    def fake_run(
        argv: Sequence[str], _timeout: float = 60.0, *, cwd: str | Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        _ = cwd
        to = argv[4].lower()
        sig = argv[5]
        if to == ADDR_PROXY and sig == "getOwners()(address[])":
            return _completed(argv, stdout=f"[{ADDR_USER}, {ADDR_OWNER}]\n")
        if to == ADDR_PROXY and sig == "getThreshold()(uint256)":
            return _completed(argv, stdout="2\n")
        if to == ADDR_ADMIN and sig == "owner()(address)":
            return _completed(argv, stdout=ADDR_OWNER + "\n")
        return _completed(argv, stderr="revert", returncode=1)

    monkeypatch.setattr(helper, "_rpc", fake_rpc)
    monkeypatch.setattr(helper, "_run", fake_run)

    res = helper.dispatch("inspect", {"rpc": "fork", "address": ADDR_PROXY})
    assert res["ok"] is True
    assert res["is_contract"] is True
    assert res["code_size"] == 4
    assert res["proxy"]["eip1967_implementation"] == ADDR_IMPL
    assert res["proxy"]["eip1967_admin"] == ADDR_ADMIN
    assert res["proxy"]["safe_singleton"] == ADDR_VAULT
    assert res["admin_owner"] == ADDR_OWNER
    assert res["probes"]["getOwners"] == [ADDR_USER, ADDR_OWNER]
    assert res["probes"]["getThreshold"] == 2
    assert "paused" not in res["probes"]


def test_decode_calldata_and_decode_tx(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _write_fork_record(tmp_path / "state", name="default", port=8545)
    monkeypatch.setattr(helper, "_rpc", _always_live_rpc)

    tx_hash = "0x" + "12" * 32
    responses: dict[tuple[str, str], str] = {
        ("cast", "calldata-decode"): f"{ADDR_SPENDER}\n1000\n",
        ("cast", "4byte-decode"): f'1) "transfer(address,uint256)"\n{ADDR_SPENDER}\n500\n',
        ("cast", "tx"): json.dumps(
            {
                "from": ADDR_USER,
                "to": ADDR_ERC20,
                "value": "0x0",
                "input": "0xa9059cbb" + "00" * 64,
            }
        ),
        ("cast", "receipt"): json.dumps(
            {
                "status": "0x1",
                "gasUsed": "0xc350",
                "logs": [
                    {
                        "address": ADDR_ERC20,
                        "topics": [helper.TOPIC_APPROVAL],
                        "data": "0x01",
                    }
                ],
            }
        ),
        ("cast", "4byte-event"): "Approval(address,address,uint256)\n",
    }

    def fake_run(
        argv: Sequence[str], _timeout: float = 60.0, *, cwd: str | Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        _ = cwd
        return _completed(argv, stdout=responses[(argv[0], argv[1])])

    monkeypatch.setattr(helper, "_run", fake_run)

    cd_res = helper.dispatch(
        "decode_calldata",
        {"data": "0xa9059cbb" + "00" * 64, "signature": "transfer(address,uint256)"},
    )
    assert cd_res == {
        "ok": True,
        "selector": "0xa9059cbb",
        "signature": "transfer(address,uint256)",
        "args": [ADDR_SPENDER, "1000"],
    }

    tx_res = helper.dispatch("decode_tx", {"rpc": "fork", "tx_hash": tx_hash})
    assert tx_res["ok"] is True
    assert tx_res["status"] == "0x1"
    assert tx_res["input"]["signature"] == "transfer(address,uint256)"
    assert tx_res["logs"][0]["event_signature"] == "Approval(address,address,uint256)"


def test_owner_edges_from_logs_and_direct_check_merge() -> None:
    contract = "0x" + "ab" * 20
    edges = [
        {"kind": "owner", "contract": contract, "detail": {"contract": contract, "owner": "0x1"}},
        {
            "kind": "owner",
            "contract": contract.upper().replace("0X", "0x"),
            "detail": {"via": "owner()"},
        },
        {"kind": "role", "contract": contract, "detail": {"role": "0x00"}},
        {"kind": "role", "contract": contract, "detail": {"role": "0x00"}},
    ]
    merged = helper._dedupe_edges(edges)
    assert [edge["kind"] for edge in merged] == ["owner", "role"]
    assert merged[0]["detail"] == {"contract": contract, "owner": "0x1", "via": "owner()"}


def test_slither_single_file_runs_from_its_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_run(
        argv: Sequence[str], _timeout: float = 60.0, *, cwd: str | Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        seen["argv"], seen["cwd"] = list(argv), str(cwd)
        return _completed(argv, stdout=json.dumps({"success": True, "results": {}}))

    monkeypatch.setattr(helper, "_run", fake_run)
    helper.dispatch("slither", {"path": "/workspace/app/Lab.sol"})
    assert seen["argv"][:2] == ["slither", "/workspace/app/Lab.sol"]
    assert seen["cwd"] == "/workspace/app"


def test_fork_start_reports_anvil_output_when_it_exits_early(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    log = tmp_path / "anvil.log"
    log.write_text("Error: failed to get fork block number\n", encoding="utf-8")
    monkeypatch.setattr(helper, "_probe_fork_block", lambda _url: None)
    monkeypatch.setattr(helper, "_pid_alive", lambda _pid: False)
    with pytest.raises(helper.HelperError, match=r"exited before becoming ready.*fork block"):
        helper._wait_for_fork_ready("http://127.0.0.1:1", 123, "main", log)


def test_anvil_env_strips_loopback_proxy_and_sets_no_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:48080")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:48080")
    monkeypatch.setenv("HTTPS_PROXY", "http://corp-proxy.internal:8080")
    monkeypatch.setenv("ALL_PROXY", "http://localhost:48080")
    monkeypatch.setenv("NO_PROXY", "example.local")

    env = helper._anvil_env()
    assert "HTTP_PROXY" not in env
    assert "http_proxy" not in env
    assert "ALL_PROXY" not in env
    assert env["HTTPS_PROXY"] == "http://corp-proxy.internal:8080"
    no_proxy_hosts = {h.strip().lower() for h in env["NO_PROXY"].split(",")}
    assert {"example.local", "localhost", "127.0.0.1", "host.docker.internal"} <= no_proxy_hosts
    assert env["no_proxy"] == env["NO_PROXY"]


def test_choose_free_port_skips_port_reserved_by_live_pid(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _write_fork_record(tmp_path / "state", name="booting", port=helper.FORK_PORT_BASE)
    monkeypatch.setattr(helper, "_probe_fork_block", lambda _url: None)
    monkeypatch.setattr(helper, "_pid_alive", lambda pid: pid == 999999)
    monkeypatch.setattr(helper, "_port_is_free", lambda _port: True)

    assert helper._choose_free_port() == helper.FORK_PORT_BASE + 1


def test_wait_for_fork_ready_rejects_exited_child_even_if_port_responds(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    log = tmp_path / "anvil.log"
    log.write_text("Error: Address already in use (os error 98)\n", encoding="utf-8")
    monkeypatch.setattr(helper, "_probe_fork_block", lambda _url: 0)
    monkeypatch.setattr(helper, "_child_exited", lambda _pid: True)
    with pytest.raises(helper.HelperError, match=r"exited before becoming ready.*Address already"):
        helper._wait_for_fork_ready("http://127.0.0.1:8545", 123, "dup", log)


def test_fork_start_cleans_up_provisional_record_on_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(helper, "_spawn", lambda _argv, _log: 42424)
    monkeypatch.setattr(helper, "_probe_fork_block", lambda _url: None)
    monkeypatch.setattr(helper, "_pid_alive", lambda _pid: False)

    res = helper.dispatch("fork_start", {"name": "broken", "port": 8560})
    assert res["ok"] is False
    assert not (tmp_path / "state" / "forks" / "broken.json").exists()
