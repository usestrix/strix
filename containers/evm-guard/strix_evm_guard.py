#!/usr/bin/env python3
"""Fork-only guard in front of Foundry's ``cast`` and ``forge`` in the sandbox.

The image installs the real Foundry binaries outside ``PATH`` and links ``cast``
and ``forge`` to this script. A command that would broadcast a transaction runs
only when every RPC URL it names is a loopback host (the local ``anvil`` fork)
or a host listed in ``STRIX_EVM_FORK_HOSTS``; contract verification, which
publishes source to an explorer, is refused outright. Everything else passes
through unchanged.

This is defence in depth against an agent mistake, not a security boundary: a
process that calls the real binary or a raw JSON-RPC client is not stopped.
"""

from __future__ import annotations

import ipaddress
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit


if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


REAL_BIN_DIR_ENV = "STRIX_FOUNDRY_REAL_BIN"
DEFAULT_REAL_BIN_DIR = "/opt/foundry/bin"
FORK_HOSTS_ENV = "STRIX_EVM_FORK_HOSTS"

# ``--fork-url`` is a visible alias of ``--rpc-url``; ``-f`` is the fork URL
# only in forge (in cast it is ``--file``).
_URL_FLAGS = {
    "cast": ("--rpc-url", "--fork-url", "-r"),
    "forge": ("--rpc-url", "--fork-url", "-r", "-f"),
}

# Subcommand names and their visible aliases (foundry v1.x ``opts.rs``).
_CAST_BROADCAST = frozenset({"send", "s", "batch-send", "bs", "publish", "p"})
_CAST_RPC = frozenset({"rpc", "rp"})
# Building or signing a transaction offline is fine; publishing it is caught above.
_CAST_OFFLINE_SIGNING = frozenset({"wallet", "w", "mktx", "m", "batch-mktx", "bm"})
# Any other cast command given a signer can write on-chain (``erc20 transfer``,
# ``safe``, ``erc4626 deposit`` ...), so it is held to the fork rule too.
_SIGNER_FLAGS = frozenset(
    {
        "--private-key",
        "--private-keys",
        "--mnemonic",
        "--mnemonics",
        "--keystore",
        "--keystores",
        "--account",
        "--accounts",
        "--ledger",
        "--trezor",
        "--aws",
        "--gcp",
        "--turnkey",
        "--browser",
        "--interactive",
        "--unlocked",
    }
)
_FORGE_BROADCAST_CAPABLE = frozenset({"script", "create", "c"})
_FORGE_BROADCAST_FLAGS = frozenset({"--broadcast", "--resume"})
_FORGE_PUBLISH = frozenset({"verify-contract", "v"})


def _subcommand(args: Sequence[str]) -> tuple[str | None, list[str]]:
    for index, arg in enumerate(args):
        if not arg.startswith("-"):
            return arg, list(args[index + 1 :])
    return None, []


def _rpc_urls(tool: str, args: Sequence[str]) -> list[str]:
    urls: list[str] = []
    for index, arg in enumerate(args):
        for flag in _URL_FLAGS[tool]:
            if arg == flag and index + 1 < len(args):
                urls.append(args[index + 1])
            elif flag.startswith("--") and arg.startswith(f"{flag}="):
                urls.append(arg.split("=", 1)[1])
    return urls


def _fork_hosts(env: Mapping[str, str]) -> set[str]:
    raw = env.get(FORK_HOSTS_ENV, "")
    return {host.strip().lower() for host in raw.split(",") if host.strip()}


def is_fork_url(url: str, env: Mapping[str, str]) -> bool:
    """Whether ``url`` points at a loopback host or an allowed fork host."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    if not host:
        return False
    if host == "localhost" or host in _fork_hosts(env):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _require_fork(
    tool: str, action: str, args: Sequence[str], env: Mapping[str, str]
) -> str | None:
    if "--flashbots" in args:
        return f"{tool} {action} --flashbots sends to a public relay; target the local fork."
    urls = _rpc_urls(tool, args)
    if not urls:
        return (
            f"{tool} {action} broadcasts a transaction; pass an explicit "
            "--rpc-url http://127.0.0.1:8545 pointing at the local anvil fork "
            "(ETH_RPC_URL and foundry.toml endpoints are not trusted here)."
        )
    remote = [url for url in urls if not is_fork_url(url, env)]
    if remote:
        return (
            f"{tool} {action} would broadcast to {', '.join(remote)}. Only a local "
            f"fork (loopback, or a host in {FORK_HOSTS_ENV}) may receive "
            "transactions. Start `anvil --fork-url <rpc>` and target 127.0.0.1:8545."
        )
    return None


def check(tool: str, args: Sequence[str], env: Mapping[str, str]) -> str | None:  # noqa: PLR0911
    """Return a refusal reason, or ``None`` when the command may run."""
    subcommand, rest = _subcommand(args)
    if tool == "cast":
        if subcommand in _CAST_BROADCAST:
            return _require_fork(tool, subcommand, rest, env)
        if subcommand in _CAST_RPC:
            method, _ = _subcommand(rest)
            if method and "send" in method.lower():
                return _require_fork(tool, f"rpc {method}", rest, env)
        if subcommand not in _CAST_OFFLINE_SIGNING and any(
            arg.split("=", 1)[0] in _SIGNER_FLAGS for arg in rest
        ):
            return _require_fork(tool, f"{subcommand} with a signer", rest, env)
        return None
    if tool == "forge":
        if subcommand in _FORGE_PUBLISH or "--verify" in args:
            return (
                "forge contract verification publishes source to a public explorer "
                "and is disabled in the Strix sandbox."
            )
        if subcommand in _FORGE_BROADCAST_CAPABLE and _FORGE_BROADCAST_FLAGS & set(rest):
            return _require_fork(tool, subcommand, rest, env)
    return None


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    tool = Path(argv[0]).name
    args = argv[1:]
    if tool not in {"cast", "forge"}:
        sys.stderr.write(f"strix-evm-guard: invoke as cast or forge, not {tool}\n")
        return 2
    reason = check(tool, args, os.environ)
    if reason is not None:
        sys.stderr.write(f"strix-evm-guard: refused: {reason}\n")
        return 2
    real = Path(os.environ.get(REAL_BIN_DIR_ENV, DEFAULT_REAL_BIN_DIR)) / tool
    os.execv(real, [str(real), *args])  # noqa: S606  # nosec B606 - fixed binary path
    return 0  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main())
