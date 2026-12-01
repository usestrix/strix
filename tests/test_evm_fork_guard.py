"""Tests for the sandbox's fork-only ``cast``/``forge`` guard."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest


if TYPE_CHECKING:
    from types import ModuleType


_GUARD_PATH = (
    Path(__file__).resolve().parents[1] / "containers" / "evm-guard" / "strix_evm_guard.py"
)


def _load_guard() -> ModuleType:
    spec = importlib.util.spec_from_file_location("strix_evm_guard", _GUARD_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


guard = _load_guard()
FORK = "http://127.0.0.1:8545"
MAINNET = "https://eth.example-rpc.invalid/v2/key"


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("cast", ["send", "0xabc", "f()", "--rpc-url", MAINNET, "--private-key", "0x1"]),
        ("cast", ["s", "0xabc", "f()", "-r", MAINNET]),
        ("cast", ["send", "0xabc", "f()", f"--rpc-url={MAINNET}", "--unlocked"]),
        ("cast", ["send", "0xabc", "f()"]),
        ("cast", ["send", "0xabc", "f()", "--rpc-url", FORK, "--flashbots"]),
        ("cast", ["publish", "0x02f8", "--rpc-url", MAINNET]),
        ("cast", ["batch-send", "--rpc-url", MAINNET]),
        ("cast", ["rpc", "eth_sendRawTransaction", "0x02f8", "--rpc-url", MAINNET]),
        ("cast", ["erc20", "transfer", "0xt", "0xr", "1", "--private-key", "0x1", "-r", MAINNET]),
        ("cast", ["send", "0xabc", "f()", "--rpc-url", FORK, "--rpc-url", MAINNET]),
        ("forge", ["script", "Exploit.s.sol", "--broadcast", "--rpc-url", MAINNET]),
        ("forge", ["script", "Exploit.s.sol", "--broadcast", "-f", MAINNET]),
        ("forge", ["script", "Exploit.s.sol", "--resume"]),
        ("forge", ["create", "src/A.sol:A", "--broadcast", "--rpc-url", MAINNET]),
        ("forge", ["verify-contract", "0xabc", "src/A.sol:A"]),
        ("forge", ["create", "src/A.sol:A", "--rpc-url", FORK, "--broadcast", "--verify"]),
    ],
)
def test_broadcast_outside_fork_is_refused(tool: str, args: list[str]) -> None:
    assert guard.check(tool, args, {}) is not None


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("cast", ["call", "0xabc", "balanceOf(address)(uint256)", "0xdef", "--rpc-url", MAINNET]),
        ("cast", ["send", "0xabc", "f()", "--rpc-url", FORK, "--unlocked", "--from", "0xdef"]),
        ("cast", ["send", "0xabc", "f()", "--rpc-url", "http://localhost:8545"]),
        ("cast", ["send", "0xabc", "f()", "--rpc-url", "http://[::1]:8545"]),
        ("cast", ["rpc", "anvil_impersonateAccount", "0xdef", "--rpc-url", FORK]),
        ("cast", ["rpc", "eth_getBalance", "0xdef", "latest", "--rpc-url", MAINNET]),
        ("cast", ["wallet", "sign", "hello", "--private-key", "0x1"]),
        ("cast", ["mktx", "0xabc", "f()", "--private-key", "0x1", "--rpc-url", MAINNET]),
        ("cast", ["calldata-decode", "transfer(address,uint256)", "0xa9059cbb"]),
        ("forge", ["test", "--fork-url", MAINNET, "--fork-block-number", "1"]),
        ("forge", ["script", "Exploit.s.sol", "--fork-url", MAINNET]),
        ("forge", ["script", "Exploit.s.sol", "--broadcast", "--rpc-url", FORK]),
    ],
)
def test_reads_and_fork_transactions_pass(tool: str, args: list[str]) -> None:
    assert guard.check(tool, args, {}) is None


def test_fork_hosts_env_allows_a_named_fork_host() -> None:
    args = ["send", "0xabc", "f()", "--rpc-url", "http://anvil-fork:8545"]
    assert guard.check("cast", args, {}) is not None
    assert guard.check("cast", args, {guard.FORK_HOSTS_ENV: "anvil-fork"}) is None


def test_main_refuses_without_exec(capsys: pytest.CaptureFixture[str]) -> None:
    assert guard.main(["/usr/local/bin/cast", "publish", "0x02", "--rpc-url", MAINNET]) == 2
    assert "refused" in capsys.readouterr().err


def test_main_execs_real_binary(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[tuple[Path, list[str]]] = []
    monkeypatch.setenv(guard.REAL_BIN_DIR_ENV, str(tmp_path))
    monkeypatch.setattr(guard.os, "execv", lambda path, argv: calls.append((path, argv)))
    guard.main(["cast", "call", "0xabc", "f()"])
    assert calls == [(tmp_path / "cast", [str(tmp_path / "cast"), "call", "0xabc", "f()"])]
