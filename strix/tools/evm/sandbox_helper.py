#!/usr/bin/env python3
"""Stdlib-only EVM sandbox helper for Strix.

Uploaded into the sandbox container and invoked as:
    python3 /workspace/evm/.helper/strix_evm_helper.py <command> '<json-args>'

Prints exactly one JSON object to stdout (``{"ok": true, ...}`` or
``{"ok": false, "error": "..."}``) and exits 0 for both handled outcomes.

Safety invariants enforced here:
- All state-changing operations (``simulate``, ``forge_poc``) refuse any target
  other than a local loopback ``anvil`` fork started by ``fork_start``.
- Public RPC URLs are strictly read-only inputs and are redacted before any
  disk record or output.
- Private keys, mnemonics, and signers are never accepted; local-fork sends use
  ``anvil_impersonateAccount`` + ``cast send --unlocked``.
"""

from __future__ import annotations

import contextlib
import fcntl
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence


STATE_DIR_ENV = "STRIX_EVM_STATE_DIR"
DEFAULT_STATE_DIR = Path("/workspace/.strix-evm")
POC_DIR_ENV = "STRIX_EVM_POC_DIR"
DEFAULT_POC_DIR = Path("/workspace/evm/poc")

FORK_PORT_BASE = 8545
FORK_PORT_COUNT = 50
FORK_READY_TIMEOUT = 60.0
MAX_LOG_CHUNKS = 2000
MAX_ROLE_MEMBERS = 50
MAX_SLITHER_FINDINGS = 60
TRACE_TAIL_CHARS = 8000
FORGE_OUTPUT_TAIL_CHARS = 12000
GAS_FUND_THRESHOLD_WEI = 50_000_000_000_000_000  # 0.05 ETH
GAS_FUND_ADD_WEI = 1_000_000_000_000_000_000  # 1.0 ETH

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
ZERO_BYTES32 = "0x" + "00" * 32
SENTINEL_MODULES = "0x0000000000000000000000000000000000000001"
PERMIT2_ADDRESS = "0x000000000022d473030f116ddee9f6b43ac78ba3"

EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
EIP1967_BEACON_SLOT = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
EIP1822_SLOT = "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7"

TOPIC_APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
TOPIC_APPROVAL_FOR_ALL = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31"
TOPIC_ROLE_GRANTED = "0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d"
TOPIC_OWNERSHIP_TRANSFERRED = "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0"

COMMON_ROLE_NAMES: tuple[str, ...] = (
    "MINTER_ROLE",
    "PAUSER_ROLE",
    "UPGRADER_ROLE",
    "ADMIN_ROLE",
    "OPERATOR_ROLE",
    "PROPOSER_ROLE",
    "EXECUTOR_ROLE",
    "CANCELLER_ROLE",
    "BURNER_ROLE",
    "MANAGER_ROLE",
    "RELAYER_ROLE",
    "SIGNER_ROLE",
)
TIMELOCK_ROLE_NAMES: tuple[str, ...] = (
    "PROPOSER_ROLE",
    "EXECUTOR_ROLE",
    "CANCELLER_ROLE",
)

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_TX_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_HEX_RE = re.compile(r"^0x[0-9a-fA-F]*$")
_FORK_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_POC_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_RANGE_ERROR_MARKERS = ("range", "limit", "too many", "exceed", "more than")
_IMPACT_ORDER: dict[str, int] = {
    "High": 0,
    "Medium": 1,
    "Low": 2,
    "Informational": 3,
    "Optimization": 4,
}

_KECCAK_CACHE: dict[str, str] = {}


class HelperError(RuntimeError):
    """Expected, user-facing helper error serialized as ``{"ok": false}``."""


class RpcError(HelperError):
    """JSON-RPC transport or node error."""

    def __init__(self, message: str, code: int | None = None) -> None:
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# Subprocess and JSON-RPC seams (monkeypatched in unit tests)
# ---------------------------------------------------------------------------


def _run(
    argv: Sequence[str],
    timeout: float = 60.0,
    *,
    cwd: str | Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run an external binary with ``shell=False``."""
    return subprocess.run(  # noqa: S603
        list(argv),
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(cwd) if cwd is not None else None,
        check=False,
    )


_PROXY_ENV_VARS: tuple[str, ...] = (
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
)
_NO_PROXY_HOSTS: tuple[str, ...] = (
    "localhost",
    "127.0.0.1",
    "::1",
    "host.docker.internal",
    "gateway.docker.internal",
)


def _anvil_env() -> dict[str, str]:
    """Build a subprocess environment for ``anvil`` that bypasses the sandbox MITM proxy.

    The sandbox entrypoint exports ``HTTP_PROXY``/``HTTPS_PROXY``/``ALL_PROXY`` pointing at
    the local Caido proxy (``127.0.0.1:48080``). Routing ``anvil --fork-url`` JSON-RPC
    traffic through Caido fails whenever Caido has no active project (HTTP 500 HTML) and
    breaks/slows fork initialization. Strip loopback proxies and ensure local/Docker-host
    endpoints are listed in ``NO_PROXY``.
    """
    env = dict(os.environ)
    for var in _PROXY_ENV_VARS:
        val = env.get(var, "").strip()
        if val and _is_loopback_url(val):
            env.pop(var, None)
    existing_raw = env.get("NO_PROXY") or env.get("no_proxy") or ""
    entries = [item.strip() for item in existing_raw.split(",") if item.strip()]
    lowered = {item.lower() for item in entries}
    for host in _NO_PROXY_HOSTS:
        if host not in lowered:
            entries.append(host)
            lowered.add(host)
    merged = ",".join(entries)
    env["NO_PROXY"] = merged
    env["no_proxy"] = merged
    return env


def _spawn(argv: Sequence[str], log_path: Path) -> int:
    """Launch a detached background process (used only for ``anvil``)."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("wb") as log_file:
        proc = subprocess.Popen(  # noqa: S603
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
            env=_anvil_env(),
        )
    return proc.pid


def _is_loopback_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return False
    host = parts.hostname.lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_local_or_host_url(url: str) -> bool:
    if _is_loopback_url(url):
        return True
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    return host in {"host.docker.internal", "gateway.docker.internal"}


def _rpc(
    url: str,
    method: str,
    params: Sequence[Any] | None = None,
    timeout: float = 30.0,
) -> Any:
    """Execute a single JSON-RPC 2.0 POST request."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise HelperError(f"invalid RPC URL: {redact_url(url)}")

    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": list(params) if params is not None else [],
        }
    ).encode("utf-8")
    req = urllib.request.Request(  # noqa: S310 - scheme validated above
        url,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if _is_local_or_host_url(url)
        else urllib.request.build_opener()
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise RpcError(f"RPC HTTP {exc.code} on {method} ({redact_url(url)}): {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RpcError(f"RPC connection failed on {method} ({redact_url(url)}): {exc}") from exc

    try:
        payload_raw = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RpcError(f"invalid JSON-RPC response on {method}: {raw[:200]}") from exc

    payload = _as_dict(payload_raw)
    if payload is None:
        raise RpcError(f"unexpected JSON-RPC payload type on {method}")
    err = payload.get("error")
    if err is not None:
        err_dict = _as_dict(err)
        if err_dict is not None:
            code = err_dict.get("code")
            msg = str(err_dict.get("message", err_dict))
            raise RpcError(msg, code=code if isinstance(code, int) else None)
        raise RpcError(str(err))
    return payload.get("result")


def _as_dict(value: object) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return cast("dict[str, Any]", value)
    return None


def _as_list(value: object) -> list[object] | None:
    if isinstance(value, list):
        return cast("list[object]", value)
    return None


# ---------------------------------------------------------------------------
# General utilities
# ---------------------------------------------------------------------------


def _state_dir() -> Path:
    raw = os.environ.get(STATE_DIR_ENV, "").strip()
    return Path(raw) if raw else DEFAULT_STATE_DIR


def _poc_dir() -> Path:
    raw = os.environ.get(POC_DIR_ENV, "").strip()
    return Path(raw) if raw else DEFAULT_POC_DIR


def _forks_dir() -> Path:
    return _state_dir() / "forks"


def _fork_record_path(name: str) -> Path:
    return _forks_dir() / f"{name}.json"


def _fork_upstream_path(name: str) -> Path:
    return _forks_dir() / f".{name}.upstream"


def redact_url(url: str) -> str:
    """Redact credentials, path, query, and fragment from an RPC URL."""
    if not url:
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<invalid-url>"
    if not parts.scheme or not parts.hostname:
        return "<redacted>"
    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port is not None else host
    has_secret_parts = bool((parts.path and parts.path != "/") or parts.query or parts.fragment)
    if has_secret_parts:
        return f"{parts.scheme}://{netloc}/\u2026"
    return f"{parts.scheme}://{netloc}"


def _scrub_url(text: str, url: str) -> str:
    if not url:
        return text
    return text.replace(url, redact_url(url))


def _validate_address(value: Any, field: str = "address") -> str:
    if not isinstance(value, str) or not _ADDRESS_RE.match(value):
        raise HelperError(f"invalid {field}: expected 0x-prefixed 40-hex address")
    return value.lower()


def _validate_fork_name(name: Any) -> str:
    if not isinstance(name, str) or not _FORK_NAME_RE.match(name):
        raise HelperError("invalid fork name: must match ^[A-Za-z0-9_-]{1,64}$")
    return name


def _validate_http_url(value: Any, field: str = "rpc_url") -> str:
    if not isinstance(value, str):
        raise HelperError(f"invalid {field}: expected http(s) URL")
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise HelperError(f"invalid {field}: expected http(s) URL")
    return value


def _hex_to_int(value: Any) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith(("0x", "0X")):
            return int(stripped, 16)
        return int(stripped, 10)
    raise HelperError(f"cannot parse integer from {value!r}")


def _parse_cast_uint(raw: str) -> int:
    token = raw.strip().split()[0]
    return int(token, 16) if token.startswith(("0x", "0X")) else int(token, 10)


def _parse_cast_bool(raw: str) -> bool:
    return raw.strip().lower() == "true"


def _parse_cast_address(raw: str) -> str | None:
    cleaned = raw.strip().strip('"')
    if _ADDRESS_RE.match(cleaned):
        addr = cleaned.lower()
        return None if addr == ZERO_ADDRESS else addr
    return None


def _parse_cast_address_list(raw: str) -> list[str]:
    found = re.findall(r"0x[0-9a-fA-F]{40}", raw)
    return [addr.lower() for addr in found]


def _word_to_address(word: Any) -> str | None:
    if not isinstance(word, str) or not word.startswith("0x"):
        return None
    hex_body = word[2:].lower()
    if len(hex_body) < 40:
        return None
    addr = "0x" + hex_body[-40:]
    return None if addr == ZERO_ADDRESS else addr


def _pad_address_topic(address: str) -> str:
    return "0x" + "0" * 24 + address.lower()[2:]


def _format_units(raw_amount: int, decimals: int | None) -> str:
    if decimals is None or decimals == 0:
        return str(raw_amount)
    scale = Decimal(10) ** decimals
    value = Decimal(raw_amount) / scale
    formatted = format(value.normalize(), "f")
    if "." in formatted:
        formatted = formatted.rstrip("0").rstrip(".")
    return formatted or "0"


def _keccak(text: str) -> str:
    cached = _KECCAK_CACHE.get(text)
    if cached is not None:
        return cached
    proc = _run(["cast", "keccak", text], 15.0)
    if proc.returncode != 0:
        raise HelperError(f"cast keccak failed: {(proc.stderr or proc.stdout).strip()}")
    digest = proc.stdout.strip().lower()
    if not _TX_HASH_RE.match(digest):
        raise HelperError(f"unexpected cast keccak output: {digest!r}")
    _KECCAK_CACHE[text] = digest
    return digest


def _load_fork_record(name: str) -> dict[str, Any] | None:
    path = _fork_record_path(name)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return _as_dict(data)


def _save_fork_record(name: str, record: dict[str, Any]) -> None:
    path = _fork_record_path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def _probe_fork_block(url: str) -> int | None:
    try:
        result = _rpc(url, "eth_blockNumber", [])
        return _hex_to_int(result)
    except (HelperError, ValueError):
        return None


def _extract_fork_name(args: dict[str, Any]) -> str:
    raw_rpc = args.get("rpc")
    if raw_rpc not in (None, ""):
        if not isinstance(raw_rpc, str) or (raw_rpc != "fork" and not raw_rpc.startswith("fork:")):
            raise HelperError(
                "refused: state-changing commands require a local fork started by fork_start"
            )
        return "default" if raw_rpc == "fork" else _validate_fork_name(raw_rpc[5:])

    fork_arg = args.get("fork", "default")
    if not isinstance(fork_arg, str) or not fork_arg:
        raise HelperError("fork name must be a non-empty string")
    if "://" in fork_arg:
        raise HelperError(
            "refused: non-fork RPC URLs are not allowed for state-changing commands; "
            "use a fork started by fork_start"
        )
    if fork_arg == "fork":
        return "default"
    if fork_arg.startswith("fork:"):
        return _validate_fork_name(fork_arg[5:])
    return _validate_fork_name(fork_arg)


def _resolve_fork_target(args: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    """Resolve and strictly verify a local fork started by ``fork_start``."""
    name = _extract_fork_name(args)
    record = _load_fork_record(name)
    if record is None:
        raise HelperError(f"fork '{name}' does not exist; start one with fork_start")
    port = record.get("port")
    if not isinstance(port, int) or not (1 <= port <= 65535):
        raise HelperError(f"fork '{name}' has an invalid port record")
    url = f"http://127.0.0.1:{port}"
    if _probe_fork_block(url) is None:
        raise HelperError(f"fork '{name}' at {url} is not responding")
    return name, url, record


def _resolve_rpc(rpc: Any) -> str:
    """Resolve ``"fork"``, ``"fork:<name>"``, or a read-only ``http(s)`` URL."""
    if not isinstance(rpc, str) or not rpc.strip():
        raise HelperError("rpc must be 'fork', 'fork:<name>', or an http(s) URL")
    value = rpc.strip()
    if value == "fork":
        _, url, _ = _resolve_fork_target({"fork": "default"})
        return url
    if value.startswith("fork:"):
        _, url, _ = _resolve_fork_target({"fork": value[5:]})
        return url
    return _validate_http_url(value, field="rpc")


def _port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


@contextlib.contextmanager
def _fork_lock() -> Iterator[None]:
    """Serialize fork port reservation and record updates across concurrent helper processes."""
    forks_dir = _forks_dir()
    forks_dir.mkdir(parents=True, exist_ok=True)
    lock_path = forks_dir / ".lock"
    with lock_path.open("a+b") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _choose_free_port() -> int:
    used_ports: set[int] = set()
    forks_dir = _forks_dir()
    if forks_dir.exists():
        for rec_file in forks_dir.glob("*.json"):
            rec = _load_fork_record(rec_file.stem)
            if rec and isinstance(rec.get("port"), int):
                port = rec["port"]
                pid = rec.get("pid")
                if (isinstance(pid, int) and _pid_alive(pid)) or (
                    _probe_fork_block(f"http://127.0.0.1:{port}") is not None
                ):
                    used_ports.add(port)
    for offset in range(FORK_PORT_COUNT):
        candidate = FORK_PORT_BASE + offset
        if candidate not in used_ports and _port_is_free(candidate):
            return candidate
    raise HelperError(
        f"no free fork ports in range {FORK_PORT_BASE}..{FORK_PORT_BASE + FORK_PORT_COUNT - 1}"
    )


def _cast_call_lines(
    rpc_url: str,
    to: str,
    signature: str,
    call_args: Sequence[str] | None = None,
    *,
    from_addr: str | None = None,
    block: str | int | None = None,
    timeout: float = 30.0,
) -> list[str]:
    argv = ["cast", "call", "--rpc-url", rpc_url]
    if from_addr:
        argv.extend(["--from", from_addr])
    if block is not None and str(block) != "":
        argv.extend(["--block", str(block)])
    argv.extend([to, signature])
    if call_args:
        argv.extend(str(item) for item in call_args)
    proc = _run(argv, timeout)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        raise HelperError(_scrub_url(err or f"cast call failed ({proc.returncode})", rpc_url))
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _probe_call(
    rpc_url: str,
    to: str,
    signature: str,
    call_args: Sequence[str] | None = None,
) -> list[str] | None:
    try:
        return _cast_call_lines(rpc_url, to, signature, call_args, timeout=20.0)
    except (HelperError, subprocess.SubprocessError, OSError):
        return None


def _get_storage_word(rpc_url: str, address: str, slot: str) -> str:
    result = _rpc(rpc_url, "eth_getStorageAt", [address, slot, "latest"])
    if not isinstance(result, str):
        raise RpcError(f"unexpected eth_getStorageAt result: {result!r}")
    return result


def _is_contract(rpc_url: str, address: str) -> tuple[bool, int]:
    code = _rpc(rpc_url, "eth_getCode", [address, "latest"])
    if not isinstance(code, str) or not code.startswith("0x"):
        return False, 0
    size = (len(code) - 2) // 2
    return size > 0, size


# ---------------------------------------------------------------------------
# 1 & 2. Fork lifecycle commands
# ---------------------------------------------------------------------------


def _build_anvil_argv(
    port: int, rpc_url: str, block_num: int | None, chain_id_req: int | None
) -> list[str]:
    argv = ["anvil", "--host", "127.0.0.1", "--port", str(port)]
    if rpc_url:
        argv.extend(["--fork-url", rpc_url])
        if block_num is not None:
            argv.extend(["--fork-block-number", str(block_num)])
    if chain_id_req is not None:
        argv.extend(["--chain-id", str(chain_id_req)])
    argv.append("--silent")
    return argv


def _log_tail(log_path: Path | None, limit: int = 600) -> str:
    if log_path is None or not log_path.is_file():
        return ""
    text = log_path.read_text(encoding="utf-8", errors="replace").strip()
    return text[-limit:]


def _child_exited(pid: int) -> bool:
    """Return True if ``pid`` is a direct child that has already exited (reaping it)."""
    try:
        reaped, _status = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        return False
    return reaped == pid


def _pid_alive(pid: int) -> bool:
    # anvil is this helper's child: reap it first, or an exited anvil stays a zombie
    # that still answers kill(pid, 0).
    if _child_exited(pid):
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _wait_for_fork_ready(url: str, pid: int, name: str, log_path: Path | None = None) -> int:
    deadline = time.monotonic() + FORK_READY_TIMEOUT
    while time.monotonic() < deadline:
        if _child_exited(pid):
            tail = _log_tail(log_path)
            raise HelperError(
                f"anvil fork '{name}' exited before becoming ready"
                + (f"; anvil output: {tail}" if tail else "")
            )
        live_block = _probe_fork_block(url)
        if live_block is not None and not _child_exited(pid):
            return live_block
        if not _pid_alive(pid):
            tail = _log_tail(log_path)
            raise HelperError(
                f"anvil fork '{name}' exited before becoming ready"
                + (f"; anvil output: {tail}" if tail else "")
            )
        time.sleep(0.15)
    _terminate_pid(pid)
    tail = _log_tail(log_path)
    raise HelperError(
        f"anvil fork '{name}' failed to become ready within {FORK_READY_TIMEOUT}s"
        + (f"; anvil output: {tail}" if tail else "")
    )


def _cleanup_failed_fork_record(name: str, pid: int) -> None:
    with _fork_lock():
        rec = _load_fork_record(name)
        if rec is not None and rec.get("pid") == pid:
            rec_path = _fork_record_path(name)
            if rec_path.exists():
                rec_path.unlink()


def _select_fork_port(port_arg: Any) -> int:
    if port_arg is not None and port_arg != 0:
        port = int(port_arg)
        if not (1 <= port <= 65535):
            raise HelperError(f"invalid port: {port}")
        return port
    return _choose_free_port()


def _probe_existing_fork(
    name: str,
) -> tuple[dict[str, Any] | None, tuple[int, int, str] | None]:
    """Return ``(ready_response, None)`` or ``(None, (port, pid, url))`` if starting."""
    existing = _load_fork_record(name)
    if existing is None or not isinstance(existing.get("port"), int):
        return None, None
    port = existing["port"]
    url = f"http://127.0.0.1:{port}"
    live_block = _probe_fork_block(url)
    if live_block is not None:
        live_chain_id = _hex_to_int(_rpc(url, "eth_chainId", []))
        return (
            {
                "name": name,
                "url": url,
                "port": port,
                "block_number": live_block,
                "chain_id": live_chain_id,
            },
            None,
        )
    pid = existing.get("pid")
    if isinstance(pid, int) and _pid_alive(pid):
        return None, (port, pid, url)
    return None, None


def _finalize_fork_record(
    name: str,
    *,
    port: int,
    pid: int,
    rpc_url: str,
    block_num: int | None,
    live_block: int,
    live_chain_id: int,
) -> None:
    with _fork_lock():
        record: dict[str, Any] = {
            "name": name,
            "port": port,
            "pid": pid,
            "rpc_url_redacted": redact_url(rpc_url),
            "block": block_num if block_num is not None else live_block,
            "chain_id": live_chain_id,
            "started_at": datetime.now(UTC).isoformat(),
        }
        _save_fork_record(name, record)
        upstream_file = _fork_upstream_path(name)
        if rpc_url:
            upstream_file.write_text(rpc_url, encoding="utf-8")
            upstream_file.chmod(0o600)
        elif upstream_file.exists():
            upstream_file.unlink()


def cmd_fork_start(args: dict[str, Any]) -> dict[str, Any]:
    name = _validate_fork_name(args.get("name", "default"))
    rpc_url_raw = args.get("rpc_url")
    rpc_url = _validate_http_url(rpc_url_raw, "rpc_url") if rpc_url_raw else ""
    block_arg = args.get("block")
    block_num = _hex_to_int(block_arg) if block_arg not in (None, "", 0) else None
    chain_id_arg = args.get("chain_id")
    chain_id_req = _hex_to_int(chain_id_arg) if chain_id_arg not in (None, "", 0) else None

    log_path = _state_dir() / "logs" / f"anvil-{name}.log"
    spawned = False

    with _fork_lock():
        ready_resp, starting = _probe_existing_fork(name)
        if ready_resp is not None:
            return ready_resp
        if starting is not None:
            port, pid, url = starting
        else:
            port = _select_fork_port(args.get("port"))
            argv = _build_anvil_argv(port, rpc_url, block_num, chain_id_req)
            pid = _spawn(argv, log_path)
            spawned = True
            url = f"http://127.0.0.1:{port}"
            # Claim the port in the fork record before releasing the lock so concurrent
            # fork_start calls never select the same port while anvil is still booting.
            _save_fork_record(
                name,
                {
                    "name": name,
                    "port": port,
                    "pid": pid,
                    "rpc_url_redacted": redact_url(rpc_url),
                    "block": block_num,
                    "chain_id": chain_id_req,
                    "started_at": datetime.now(UTC).isoformat(),
                },
            )

    try:
        live_block = _wait_for_fork_ready(url, pid, name, log_path)
        live_chain_id = _hex_to_int(_rpc(url, "eth_chainId", []))
    except Exception:
        if spawned:
            _cleanup_failed_fork_record(name, pid)
        raise

    if spawned:
        _finalize_fork_record(
            name,
            port=port,
            pid=pid,
            rpc_url=rpc_url,
            block_num=block_num,
            live_block=live_block,
            live_chain_id=live_chain_id,
        )

    return {
        "name": name,
        "url": url,
        "port": port,
        "block_number": live_block,
        "chain_id": live_chain_id,
    }


def _terminate_pid(pid: int) -> None:
    if pid <= 0:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except PermissionError:
        return
    for _ in range(20):
        if not _pid_alive(pid):
            return
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        return


def cmd_fork_status(args: dict[str, Any]) -> dict[str, Any]:
    _ = args
    forks: list[dict[str, Any]] = []
    forks_dir = _forks_dir()
    if forks_dir.exists():
        for rec_path in sorted(forks_dir.glob("*.json")):
            rec = _load_fork_record(rec_path.stem)
            if rec is None or not isinstance(rec.get("port"), int):
                continue
            url = f"http://127.0.0.1:{rec['port']}"
            block_num = _probe_fork_block(url)
            forks.append(
                {
                    "name": rec.get("name", rec_path.stem),
                    "url": url,
                    "block_number": block_num,
                    "alive": block_num is not None,
                }
            )
    return {"forks": forks}


def cmd_fork_stop(args: dict[str, Any]) -> dict[str, Any]:
    name = _validate_fork_name(args.get("name", "default"))
    rec = _load_fork_record(name)
    if rec is None:
        raise HelperError(f"fork '{name}' not found")
    pid = rec.get("pid")
    if isinstance(pid, int):
        _terminate_pid(pid)
    rec_path = _fork_record_path(name)
    if rec_path.exists():
        rec_path.unlink()
    upstream_path = _fork_upstream_path(name)
    if upstream_path.exists():
        upstream_path.unlink()
    return {"name": name, "stopped": True}


def cmd_fork_reset(args: dict[str, Any]) -> dict[str, Any]:
    name, url, record = _resolve_fork_target({"fork": args.get("name", "default")})
    block_arg = args.get("block")
    new_block = _hex_to_int(block_arg) if block_arg not in (None, "", 0) else None

    upstream_path = _fork_upstream_path(name)
    upstream_url = (
        upstream_path.read_text(encoding="utf-8").strip() if upstream_path.exists() else ""
    )

    params: list[Any] = []
    if upstream_url:
        forking: dict[str, Any] = {"jsonRpcUrl": upstream_url}
        target_block = new_block if new_block is not None else record.get("block")
        if isinstance(target_block, int):
            forking["blockNumber"] = target_block
        params = [{"forking": forking}]

    try:
        _rpc(url, "anvil_reset", params)
    except HelperError as exc:
        raise HelperError(_scrub_url(str(exc), upstream_url)) from exc
    live_block = _hex_to_int(_rpc(url, "eth_blockNumber", []))
    if new_block is not None:
        record["block"] = new_block
        _save_fork_record(name, record)
    return {"name": name, "url": url, "block_number": live_block}


# ---------------------------------------------------------------------------
# 3. Call
# ---------------------------------------------------------------------------


def cmd_call(args: dict[str, Any]) -> dict[str, Any]:
    rpc_url = _resolve_rpc(args.get("rpc", "fork"))
    to = _validate_address(args.get("to"), "to")
    signature = args.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        raise HelperError("signature must be a non-empty string")
    raw_call_args = _as_list(args.get("args") if args.get("args") is not None else [])
    if raw_call_args is None:
        raise HelperError("args must be a list")
    call_args = [str(item) for item in raw_call_args]
    from_raw = args.get("from")
    from_addr = _validate_address(from_raw, "from") if from_raw else None
    block = args.get("block")
    lines = _cast_call_lines(
        rpc_url,
        to,
        signature.strip(),
        call_args,
        from_addr=from_addr,
        block=block if block not in (None, "") else None,
    )
    return {"result": lines}


# ---------------------------------------------------------------------------
# 4. Inspect and Storage
# ---------------------------------------------------------------------------


def _normalize_slot(slot: Any) -> str:
    if isinstance(slot, int):
        return hex(slot)
    if isinstance(slot, str):
        cleaned = slot.strip()
        if cleaned.startswith(("0x", "0X")) and _HEX_RE.match(cleaned):
            return cleaned.lower()
        return hex(int(cleaned, 10))
    raise HelperError(f"invalid storage slot: {slot!r}")


def cmd_storage(args: dict[str, Any]) -> dict[str, Any]:
    rpc_url = _resolve_rpc(args.get("rpc", "fork"))
    address = _validate_address(args.get("address"))
    slots_raw = _as_list(args.get("slots", []))
    if slots_raw is None:
        raise HelperError("slots must be a list")
    values: dict[str, str] = {}
    for slot in slots_raw:
        key = str(slot)
        values[key] = _get_storage_word(rpc_url, address, _normalize_slot(slot))
    return {"address": address, "slots": values}


def _enumerate_role_members(rpc_url: str, address: str, role_id: str) -> list[str] | None:
    count_lines = _probe_call(rpc_url, address, "getRoleMemberCount(bytes32)(uint256)", [role_id])
    if not count_lines:
        return None
    try:
        count = _parse_cast_uint(count_lines[0])
    except ValueError:
        return None
    members: list[str] = []
    for idx in range(min(count, MAX_ROLE_MEMBERS)):
        member_lines = _probe_call(
            rpc_url, address, "getRoleMember(bytes32,uint256)(address)", [role_id, str(idx)]
        )
        if member_lines:
            parsed = _parse_cast_address(member_lines[0])
            if parsed is not None:
                members.append(parsed)
    return members


def _collect_inspect_probes(rpc_url: str, address: str) -> dict[str, Any]:
    probes: dict[str, Any] = {}
    single_address_probes = (
        ("owner", "owner()(address)"),
        ("admin", "admin()(address)"),
        ("pendingOwner", "pendingOwner()(address)"),
        ("entryPoint", "entryPoint()(address)"),
        ("implementation", "implementation()(address)"),
    )
    for key, sig in single_address_probes:
        lines = _probe_call(rpc_url, address, sig)
        if lines:
            parsed = _parse_cast_address(lines[0])
            probes[key] = parsed if parsed is not None else ZERO_ADDRESS

    owners_lines = _probe_call(rpc_url, address, "getOwners()(address[])")
    if owners_lines:
        probes["getOwners"] = _parse_cast_address_list(" ".join(owners_lines))

    threshold_lines = _probe_call(rpc_url, address, "getThreshold()(uint256)")
    if threshold_lines:
        try:
            probes["getThreshold"] = _parse_cast_uint(threshold_lines[0])
        except ValueError:
            probes["getThreshold"] = threshold_lines[0]

    modules_lines = _probe_call(
        rpc_url,
        address,
        "getModulesPaginated(address,uint256)(address[],address)",
        [SENTINEL_MODULES, "20"],
    )
    if modules_lines:
        probes["modules"] = _parse_cast_address_list(modules_lines[0])

    _collect_token_and_access_probes(rpc_url, address, probes)
    return probes


def _probe_uint_field(rpc_url: str, address: str, sig: str) -> int | str | None:
    lines = _probe_call(rpc_url, address, sig)
    if not lines:
        return None
    try:
        return _parse_cast_uint(lines[0])
    except ValueError:
        return lines[0]


def _collect_token_and_access_probes(rpc_url: str, address: str, probes: dict[str, Any]) -> None:
    for key, sig in (("name", "name()(string)"), ("symbol", "symbol()(string)")):
        lines = _probe_call(rpc_url, address, sig)
        if lines:
            probes[key] = lines[0].strip('"')

    for key, sig in (("decimals", "decimals()(uint8)"), ("totalSupply", "totalSupply()(uint256)")):
        val = _probe_uint_field(rpc_url, address, sig)
        if val is not None:
            probes[key] = val

    paused_lines = _probe_call(rpc_url, address, "paused()(bool)")
    if paused_lines:
        probes["paused"] = _parse_cast_bool(paused_lines[0])

    default_admin_members = _enumerate_role_members(rpc_url, address, ZERO_BYTES32)
    if default_admin_members is not None:
        probes["DEFAULT_ADMIN_ROLE"] = default_admin_members

    min_delay = _probe_uint_field(rpc_url, address, "getMinDelay()(uint256)")
    if min_delay is not None:
        probes["getMinDelay"] = min_delay

    if min_delay is not None or default_admin_members is not None:
        for role_name in TIMELOCK_ROLE_NAMES:
            try:
                role_id = _keccak(role_name)
            except HelperError:
                continue
            members = _enumerate_role_members(rpc_url, address, role_id)
            if members is not None:
                probes[role_name] = members


def cmd_inspect(args: dict[str, Any]) -> dict[str, Any]:
    rpc_url = _resolve_rpc(args.get("rpc", "fork"))
    address = _validate_address(args.get("address"))
    is_contract, code_size = _is_contract(rpc_url, address)

    proxy: dict[str, str | None] = {
        "eip1967_implementation": None,
        "eip1967_admin": None,
        "eip1967_beacon": None,
        "eip1822_proxiable": None,
        "safe_singleton": None,
    }
    if not is_contract:
        return {
            "address": address,
            "code_size": code_size,
            "is_contract": False,
            "proxy": proxy,
            "admin_owner": None,
            "probes": {},
        }

    proxy["eip1967_implementation"] = _word_to_address(
        _get_storage_word(rpc_url, address, EIP1967_IMPL_SLOT)
    )
    proxy["eip1967_admin"] = _word_to_address(
        _get_storage_word(rpc_url, address, EIP1967_ADMIN_SLOT)
    )
    proxy["eip1967_beacon"] = _word_to_address(
        _get_storage_word(rpc_url, address, EIP1967_BEACON_SLOT)
    )
    proxy["eip1822_proxiable"] = _word_to_address(_get_storage_word(rpc_url, address, EIP1822_SLOT))

    probes = _collect_inspect_probes(rpc_url, address)
    if "getOwners" in probes or "getThreshold" in probes:
        proxy["safe_singleton"] = _word_to_address(_get_storage_word(rpc_url, address, "0x0"))

    admin_owner: str | None = None
    admin_candidate = proxy["eip1967_admin"] or (
        probes.get("admin") if isinstance(probes.get("admin"), str) else None
    )
    if admin_candidate and admin_candidate != ZERO_ADDRESS:
        admin_is_contract, _ = _is_contract(rpc_url, admin_candidate)
        if admin_is_contract:
            owner_lines = _probe_call(rpc_url, admin_candidate, "owner()(address)")
            if owner_lines:
                admin_owner = _parse_cast_address(owner_lines[0])

    return {
        "address": address,
        "code_size": code_size,
        "is_contract": True,
        "proxy": proxy,
        "admin_owner": admin_owner,
        "probes": probes,
    }


# ---------------------------------------------------------------------------
# 5. Privileges graph expansion
# ---------------------------------------------------------------------------


def _is_range_error(exc: RpcError) -> bool:
    msg = str(exc).lower()
    return any(marker in msg for marker in _RANGE_ERROR_MARKERS)


class _LogScanner:
    def __init__(self, rpc_url: str, from_block: int, to_block: int, max_log_span: int) -> None:
        self.rpc_url = rpc_url
        self.from_block = from_block
        self.to_block = to_block
        self.max_log_span = max(1, max_log_span)
        self.chunks = 0
        self.truncated = False

    def fetch(
        self,
        topics: list[Any],
        *,
        address: str | None = None,
    ) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        if self.from_block > self.to_block or self.truncated:
            return collected

        cursor = self.from_block
        span = self.max_log_span
        while cursor <= self.to_block:
            if self.chunks >= MAX_LOG_CHUNKS:
                self.truncated = True
                break
            chunk_end = min(cursor + span - 1, self.to_block)
            log_filter: dict[str, Any] = {
                "fromBlock": hex(cursor),
                "toBlock": hex(chunk_end),
                "topics": topics,
            }
            if address is not None:
                log_filter["address"] = address
            try:
                result = _rpc(self.rpc_url, "eth_getLogs", [log_filter])
            except RpcError as exc:
                if _is_range_error(exc) and span > 1:
                    span = max(1, span // 2)
                    continue
                if _is_range_error(exc):
                    self.truncated = True
                    break
                raise
            self.chunks += 1
            result_list = _as_list(result)
            if result_list is not None:
                for item in result_list:
                    item_dict = _as_dict(item)
                    if item_dict is not None:
                        collected.append(item_dict)
            cursor = chunk_end + 1
        return collected

    def summary(self) -> dict[str, Any]:
        return {
            "from": self.from_block,
            "to": self.to_block,
            "chunks": self.chunks,
            "truncated": self.truncated,
        }


def _resolve_block_number(value: Any, rpc_url: str) -> int:
    if value is None or value == "" or str(value).lower() == "latest":
        return _hex_to_int(_rpc(rpc_url, "eth_blockNumber", []))
    return _hex_to_int(value)


def _current_timestamp(rpc_url: str) -> int:
    try:
        block = _as_dict(_rpc(rpc_url, "eth_getBlockByNumber", ["latest", False]))
        if block is not None and block.get("timestamp") is not None:
            return _hex_to_int(block["timestamp"])
    except (HelperError, ValueError):
        pass
    return int(time.time())


def _build_role_name_map() -> dict[str, str]:
    mapping: dict[str, str] = {ZERO_BYTES32: "DEFAULT_ADMIN_ROLE"}
    for name in COMMON_ROLE_NAMES:
        try:
            mapping[_keccak(name)] = name
        except HelperError:
            continue
    return mapping


def _partition_approval_logs(
    logs: Sequence[dict[str, Any]],
) -> tuple[
    set[tuple[str, str, str]],
    set[tuple[str, str, str, int]],
    set[tuple[str, str, str]],
]:
    erc20_pairs: set[tuple[str, str, str]] = set()
    erc721_items: set[tuple[str, str, str, int]] = set()
    for_all_pairs: set[tuple[str, str, str]] = set()

    for log in logs:
        token = _parse_cast_address(str(log.get("address", "")))
        topics = _as_list(log.get("topics"))
        if not token or topics is None or len(topics) < 3:
            continue
        t0 = str(topics[0]).lower()
        owner = _word_to_address(topics[1])
        spender = _word_to_address(topics[2])
        if not owner or not spender:
            continue
        if t0 == TOPIC_APPROVAL:
            if len(topics) >= 4:
                try:
                    erc721_items.add((token, owner, spender, _hex_to_int(topics[3])))
                except (HelperError, ValueError):
                    continue
            else:
                erc20_pairs.add((token, owner, spender))
        elif t0 == TOPIC_APPROVAL_FOR_ALL:
            for_all_pairs.add((token, owner, spender))

    return erc20_pairs, erc721_items, for_all_pairs


def _verify_approval_logs(
    rpc_url: str,
    logs: Sequence[dict[str, Any]],
    *,
    direction: str,
) -> list[dict[str, Any]]:
    erc20_pairs, erc721_items, for_all_pairs = _partition_approval_logs(logs)
    verified: list[dict[str, Any]] = []

    for token, owner, spender in sorted(erc20_pairs):
        lines = _probe_call(rpc_url, token, "allowance(address,address)(uint256)", [owner, spender])
        if not lines:
            continue
        try:
            amount = _parse_cast_uint(lines[0])
        except ValueError:
            continue
        if amount > 0:
            verified.append(
                {
                    "standard": "ERC20",
                    "token": token,
                    "owner": owner,
                    "spender": spender,
                    "allowance": str(amount),
                    "direction": direction,
                }
            )

    for token, owner, spender, token_id in sorted(erc721_items):
        lines = _probe_call(rpc_url, token, "getApproved(uint256)(address)", [str(token_id)])
        if lines and _parse_cast_address(lines[0]) == spender:
            verified.append(
                {
                    "standard": "ERC721",
                    "token": token,
                    "owner": owner,
                    "spender": spender,
                    "token_id": str(token_id),
                    "direction": direction,
                }
            )

    for token, owner, operator in sorted(for_all_pairs):
        lines = _probe_call(
            rpc_url, token, "isApprovedForAll(address,address)(bool)", [owner, operator]
        )
        if lines and _parse_cast_bool(lines[0]):
            verified.append(
                {
                    "standard": "ApprovalForAll",
                    "token": token,
                    "owner": owner,
                    "spender": operator,
                    "approved_for_all": True,
                    "direction": direction,
                }
            )

    return verified


def _verify_permit2_logs(
    rpc_url: str,
    logs: Sequence[dict[str, Any]],
    now_ts: int,
) -> list[dict[str, Any]]:
    triples: set[tuple[str, str, str]] = set()
    for log in logs:
        topics = _as_list(log.get("topics"))
        if topics is None or len(topics) < 4:
            continue
        owner = _word_to_address(topics[1])
        token = _word_to_address(topics[2])
        spender = _word_to_address(topics[3])
        if owner and token and spender:
            triples.add((owner, token, spender))

    active: list[dict[str, Any]] = []
    for owner, token, spender in sorted(triples):
        lines = _probe_call(
            rpc_url,
            PERMIT2_ADDRESS,
            "allowance(address,address,address)(uint160,uint48,uint48)",
            [owner, token, spender],
        )
        if not lines or len(lines) < 3:
            continue
        try:
            amount = _parse_cast_uint(lines[0])
            expiration = _parse_cast_uint(lines[1])
            nonce = _parse_cast_uint(lines[2])
        except ValueError:
            continue
        if amount > 0 and expiration > now_ts:
            active.append(
                {
                    "owner": owner,
                    "token": token,
                    "spender": spender,
                    "amount": str(amount),
                    "expiration": expiration,
                    "nonce": nonce,
                }
            )
    return active


def _verify_role_logs(
    rpc_url: str,
    logs: Sequence[dict[str, Any]],
    address: str,
) -> list[dict[str, Any]]:
    candidates: set[tuple[str, str]] = set()
    for log in logs:
        contract = _parse_cast_address(str(log.get("address", "")))
        topics = _as_list(log.get("topics"))
        if contract and topics is not None and len(topics) >= 3:
            candidates.add((contract, str(topics[1]).lower()))

    role_names = _build_role_name_map() if candidates else {}
    active: list[dict[str, Any]] = []
    for contract, role_id in sorted(candidates):
        lines = _probe_call(rpc_url, contract, "hasRole(bytes32,address)(bool)", [role_id, address])
        if lines and _parse_cast_bool(lines[0]):
            entry: dict[str, Any] = {"contract": contract, "role": role_id}
            if role_id in role_names:
                entry["name"] = role_names[role_id]
            active.append(entry)
    return active


def _verify_ownership_logs(
    rpc_url: str,
    logs: Sequence[dict[str, Any]],
    address: str,
) -> list[dict[str, Any]]:
    contracts: set[str] = set()
    for log in logs:
        contract = _parse_cast_address(str(log.get("address", "")))
        if contract:
            contracts.add(contract)
    active: list[dict[str, Any]] = []
    for contract in sorted(contracts):
        lines = _probe_call(rpc_url, contract, "owner()(address)")
        if lines and _parse_cast_address(lines[0]) == address:
            active.append({"contract": contract, "owner": address})
    return active


def _check_direct_contracts(
    rpc_url: str,
    address: str,
    contracts: Sequence[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    checks: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for contract in contracts:
        entry: dict[str, Any] = {"contract": contract}
        owner_lines = _probe_call(rpc_url, contract, "owner()(address)")
        if owner_lines and _parse_cast_address(owner_lines[0]) == address:
            entry["is_owner"] = True
            edges.append({"kind": "owner", "contract": contract, "detail": {"via": "owner()"}})

        safe_owners_lines = _probe_call(rpc_url, contract, "getOwners()(address[])")
        if safe_owners_lines and address in _parse_cast_address_list(" ".join(safe_owners_lines)):
            entry["is_safe_owner"] = True
            edges.append(
                {"kind": "safe_owner", "contract": contract, "detail": {"via": "getOwners()"}}
            )

        mod_lines = _probe_call(rpc_url, contract, "isModuleEnabled(address)(bool)", [address])
        if mod_lines and _parse_cast_bool(mod_lines[0]):
            entry["is_safe_module"] = True
            edges.append(
                {
                    "kind": "safe_module",
                    "contract": contract,
                    "detail": {"via": "isModuleEnabled()"},
                }
            )

        admin_addr: str | None = None
        with contextlib.suppress(HelperError):
            admin_addr = _word_to_address(_get_storage_word(rpc_url, contract, EIP1967_ADMIN_SLOT))
        if admin_addr == address:
            entry["is_proxy_admin"] = True
            edges.append(
                {
                    "kind": "proxy_admin",
                    "contract": contract,
                    "detail": {"via": "eip1967_admin"},
                }
            )
        elif admin_addr is not None:
            admin_owner_lines = _probe_call(rpc_url, admin_addr, "owner()(address)")
            if admin_owner_lines and _parse_cast_address(admin_owner_lines[0]) == address:
                entry["is_proxy_admin_owner"] = True
                entry["proxy_admin"] = admin_addr
                edges.append(
                    {
                        "kind": "proxy_admin",
                        "contract": contract,
                        "detail": {"via": "proxy_admin.owner()", "proxy_admin": admin_addr},
                    }
                )

        default_admin_lines = _probe_call(
            rpc_url, contract, "hasRole(bytes32,address)(bool)", [ZERO_BYTES32, address]
        )
        if default_admin_lines and _parse_cast_bool(default_admin_lines[0]):
            entry["has_default_admin_role"] = True
            edges.append(
                {
                    "kind": "role",
                    "contract": contract,
                    "detail": {"role": ZERO_BYTES32, "name": "DEFAULT_ADMIN_ROLE"},
                }
            )

        checks.append(entry)
    return checks, edges


def _check_direct_tokens(
    rpc_url: str,
    address: str,
    tokens: Sequence[str],
    contracts: Sequence[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    token_reports: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for token in tokens:
        bal_lines = _probe_call(rpc_url, token, "balanceOf(address)(uint256)", [address])
        balance = str(_parse_cast_uint(bal_lines[0])) if bal_lines else None
        allowances: dict[str, str] = {}
        for spender in contracts:
            allow_lines = _probe_call(
                rpc_url, token, "allowance(address,address)(uint256)", [address, spender]
            )
            if allow_lines:
                amount = _parse_cast_uint(allow_lines[0])
                if amount > 0:
                    allowances[spender] = str(amount)
                    edges.append(
                        {
                            "kind": "approval_granted",
                            "contract": token,
                            "detail": {"spender": spender, "allowance": str(amount)},
                        }
                    )
        token_reports.append({"token": token, "balance": balance, "allowances": allowances})
    return token_reports, edges


def _dedupe_edges(edges: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop repeats; ``owner`` edges found both in logs and by a direct check merge."""
    unique: dict[str, dict[str, Any]] = {}
    for edge in edges:
        if edge.get("kind") == "owner":
            key = f"owner|{str(edge.get('contract', '')).lower()}"
        else:
            key = json.dumps(edge, sort_keys=True)
        if key in unique:
            merged = unique[key].get("detail")
            extra = edge.get("detail")
            if isinstance(merged, dict) and isinstance(extra, dict):
                unique[key]["detail"] = {**extra, **merged}
        else:
            unique[key] = dict(edge)
    return list(unique.values())


def cmd_privileges(args: dict[str, Any]) -> dict[str, Any]:
    rpc_url = _resolve_rpc(args.get("rpc", "fork"))
    address = _validate_address(args.get("address"))
    from_block = _resolve_block_number(args.get("from_block", 0), rpc_url)
    to_block = _resolve_block_number(args.get("to_block", "latest"), rpc_url)
    max_log_span = int(args.get("max_log_span", 50000))
    contracts_raw = _as_list(args.get("contracts") if args.get("contracts") is not None else [])
    tokens_raw = _as_list(args.get("tokens") if args.get("tokens") is not None else [])
    if contracts_raw is None or tokens_raw is None:
        raise HelperError("contracts and tokens must be lists")
    contracts = [_validate_address(c, "contracts[]") for c in contracts_raw]
    tokens = [_validate_address(t, "tokens[]") for t in tokens_raw]

    addr_topic = _pad_address_topic(address)
    scanner = _LogScanner(rpc_url, from_block, to_block, max_log_span)

    granted_logs = scanner.fetch([[TOPIC_APPROVAL, TOPIC_APPROVAL_FOR_ALL], addr_topic])
    received_logs = scanner.fetch([[TOPIC_APPROVAL, TOPIC_APPROVAL_FOR_ALL], None, addr_topic])

    permit2_topics: list[str] = []
    for sig in (
        "Approval(address,address,address,uint160,uint48)",
        "Permit(address,address,address,uint160,uint48,uint48)",
    ):
        try:
            permit2_topics.append(_keccak(sig))
        except HelperError:
            continue
    permit2_logs: list[dict[str, Any]] = []
    if permit2_topics:
        permit2_logs.extend(scanner.fetch([permit2_topics, addr_topic], address=PERMIT2_ADDRESS))
        permit2_logs.extend(
            scanner.fetch([permit2_topics, None, None, addr_topic], address=PERMIT2_ADDRESS)
        )

    role_logs = scanner.fetch([TOPIC_ROLE_GRANTED, None, addr_topic])
    owner_logs = scanner.fetch([TOPIC_OWNERSHIP_TRANSFERRED, None, addr_topic])

    approvals_granted = _verify_approval_logs(rpc_url, granted_logs, direction="granted")
    approvals_received = _verify_approval_logs(rpc_url, received_logs, direction="received")
    permit2 = _verify_permit2_logs(rpc_url, permit2_logs, _current_timestamp(rpc_url))
    roles = _verify_role_logs(rpc_url, role_logs, address)
    ownerships = _verify_ownership_logs(rpc_url, owner_logs, address)
    contract_checks, contract_edges = _check_direct_contracts(rpc_url, address, contracts)
    token_checks, token_edges = _check_direct_tokens(rpc_url, address, tokens, contracts)

    edges: list[dict[str, Any]] = [
        {"kind": "approval_granted", "contract": item["token"], "detail": item}
        for item in approvals_granted
    ]
    edges.extend(
        {"kind": "approval_received", "contract": item["token"], "detail": item}
        for item in approvals_received
    )
    edges.extend({"kind": "permit2", "contract": item["token"], "detail": item} for item in permit2)
    edges.extend({"kind": "role", "contract": item["contract"], "detail": item} for item in roles)
    edges.extend(
        {"kind": "owner", "contract": item["contract"], "detail": item} for item in ownerships
    )
    edges.extend(contract_edges)
    edges.extend(token_edges)

    return {
        "address": address,
        "approvals_granted": approvals_granted,
        "approvals_received": approvals_received,
        "permit2": permit2,
        "roles": roles,
        "ownerships": ownerships,
        "contracts": contract_checks,
        "tokens": token_checks,
        "log_scan": scanner.summary(),
        "graph": {
            "address": address,
            "edges": _dedupe_edges(edges),
        },
    }


# ---------------------------------------------------------------------------
# 6 & 7. Calldata and transaction decoding
# ---------------------------------------------------------------------------


def cmd_decode_calldata(args: dict[str, Any]) -> dict[str, Any]:
    data = args.get("data")
    if not isinstance(data, str) or not _HEX_RE.match(data) or len(data) < 10:
        raise HelperError("data must be 0x-prefixed hex calldata with at least 4-byte selector")
    selector = data[:10].lower()
    signature = args.get("signature")

    if isinstance(signature, str) and signature.strip():
        sig = signature.strip()
        proc = _run(["cast", "calldata-decode", sig, data], 30.0)
        if proc.returncode != 0:
            raise HelperError((proc.stderr or proc.stdout).strip() or "cast calldata-decode failed")
        decoded_args = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        return {"selector": selector, "signature": sig, "args": decoded_args}

    proc = _run(["cast", "4byte-decode", data], 30.0)
    if proc.returncode != 0:
        raise HelperError((proc.stderr or proc.stdout).strip() or "cast 4byte-decode failed")
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    resolved_sig: str | None = None
    decoded_args = lines
    if lines:
        first = re.sub(r"^\d+\)\s*", "", lines[0]).strip().strip('"')
        if "(" in first and ")" in first:
            resolved_sig = first
            decoded_args = lines[1:]
    result: dict[str, Any] = {"selector": selector, "args": decoded_args}
    if resolved_sig is not None:
        result["signature"] = resolved_sig
    return result


def cmd_decode_tx(args: dict[str, Any]) -> dict[str, Any]:
    rpc_url = _resolve_rpc(args.get("rpc", "fork"))
    tx_hash = args.get("tx_hash")
    if not isinstance(tx_hash, str) or not _TX_HASH_RE.match(tx_hash):
        raise HelperError("invalid tx_hash: expected 0x-prefixed 64-hex hash")

    tx_proc = _run(["cast", "tx", "--rpc-url", rpc_url, "--json", tx_hash], 30.0)
    if tx_proc.returncode != 0:
        raise HelperError(
            _scrub_url((tx_proc.stderr or tx_proc.stdout).strip() or "cast tx failed", rpc_url)
        )
    rcpt_proc = _run(["cast", "receipt", "--rpc-url", rpc_url, "--json", tx_hash], 30.0)
    if rcpt_proc.returncode != 0:
        raise HelperError(
            _scrub_url(
                (rcpt_proc.stderr or rcpt_proc.stdout).strip() or "cast receipt failed", rpc_url
            )
        )

    tx_data = _as_dict(json.loads(tx_proc.stdout)) or {}
    rcpt_data = _as_dict(json.loads(rcpt_proc.stdout)) or {}

    tx_input = str(tx_data.get("input", "0x"))
    decoded_input: dict[str, Any] | None = None
    if len(tx_input) >= 10:
        try:
            decoded_input = cmd_decode_calldata({"data": tx_input})
        except HelperError:
            decoded_input = {"selector": tx_input[:10].lower(), "args": []}

    event_sig_cache: dict[str, str | None] = {}
    decoded_logs: list[dict[str, Any]] = []
    for raw_log_obj in _as_list(rcpt_data.get("logs")) or []:
        raw_log = _as_dict(raw_log_obj)
        if raw_log is None:
            continue
        topics = _as_list(raw_log.get("topics")) or []
        topic0 = str(topics[0]).lower() if topics else None
        event_sig: str | None = None
        if topic0 is not None:
            if topic0 not in event_sig_cache:
                ev_proc = _run(["cast", "4byte-event", topic0], 15.0)
                if ev_proc.returncode == 0 and ev_proc.stdout.strip():
                    event_sig_cache[topic0] = ev_proc.stdout.strip().splitlines()[0].strip()
                else:
                    event_sig_cache[topic0] = None
            event_sig = event_sig_cache[topic0]
        decoded_logs.append(
            {
                "address": str(raw_log.get("address", "")).lower(),
                "topic0": topic0,
                "event_signature": event_sig,
                "topics": [str(t) for t in topics],
                "data": str(raw_log.get("data", "0x")),
            }
        )

    return {
        "tx_hash": tx_hash.lower(),
        "from": str(tx_data.get("from", "")).lower(),
        "to": str(tx_data.get("to", "")).lower() if tx_data.get("to") else None,
        "value": str(tx_data.get("value", "0x0")),
        "status": rcpt_data.get("status"),
        "gasUsed": rcpt_data.get("gasUsed"),
        "input": decoded_input,
        "logs": decoded_logs,
    }


# ---------------------------------------------------------------------------
# 8. Local-fork transaction simulation
# ---------------------------------------------------------------------------


def _snapshot_balances(
    fork_url: str,
    accounts: Sequence[str],
    watch_tokens: Sequence[str],
) -> dict[str, dict[str, int]]:
    snap: dict[str, dict[str, int]] = {}
    for acct in accounts:
        eth_bal = _hex_to_int(_rpc(fork_url, "eth_getBalance", [acct, "latest"]))
        entry: dict[str, int] = {"ETH": eth_bal}
        for token in watch_tokens:
            lines = _probe_call(fork_url, token, "balanceOf(address)(uint256)", [acct])
            if lines:
                try:
                    entry[token] = _parse_cast_uint(lines[0])
                except ValueError:
                    continue
        snap[acct] = entry
    return snap


def _compute_balance_diff(
    before: dict[str, dict[str, int]],
    after: dict[str, dict[str, int]],
    token_decimals: dict[str, int | None],
) -> dict[str, dict[str, dict[str, Any]]]:
    diff: dict[str, dict[str, dict[str, Any]]] = {}
    for acct, before_assets in before.items():
        after_assets = after.get(acct, {})
        acct_diff: dict[str, dict[str, Any]] = {}
        for asset in sorted(set(before_assets) | set(after_assets)):
            b_val = before_assets.get(asset, 0)
            a_val = after_assets.get(asset, 0)
            delta = a_val - b_val
            if delta == 0:
                continue
            decimals = 18 if asset == "ETH" else token_decimals.get(asset)
            acct_diff[asset] = {
                "before": _format_units(b_val, decimals),
                "after": _format_units(a_val, decimals),
                "delta": _format_units(delta, decimals),
                "delta_raw": str(delta),
                "decimals": decimals,
            }
        if acct_diff:
            diff[acct] = acct_diff
    return diff


def cmd_simulate(args: dict[str, Any]) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
    _, fork_url, _ = _resolve_fork_target(args)
    from_addr = _validate_address(args.get("from"), "from")
    to_addr = _validate_address(args.get("to"), "to")
    signature = str(args.get("signature") or "").strip()
    call_args_raw = _as_list(args.get("args") if args.get("args") is not None else [])
    watch_tokens_raw = _as_list(
        args.get("watch_tokens") if args.get("watch_tokens") is not None else []
    )
    watch_accounts_raw = _as_list(
        args.get("watch_accounts") if args.get("watch_accounts") is not None else []
    )
    if call_args_raw is None or watch_tokens_raw is None or watch_accounts_raw is None:
        raise HelperError("args, watch_tokens, and watch_accounts must be lists")
    call_args = [str(item) for item in call_args_raw]
    data = str(args.get("data") or "").strip()
    value = str(args.get("value", "0"))
    watch_tokens = [_validate_address(t, "watch_tokens[]") for t in watch_tokens_raw]
    watch_accounts = [_validate_address(a, "watch_accounts[]") for a in watch_accounts_raw]
    revert_after = bool(args.get("revert_after", False))
    want_trace = bool(args.get("trace", False))
    fund_gas = bool(args.get("fund_gas", True))

    accounts: list[str] = []
    for candidate in (from_addr, to_addr, *watch_accounts):
        if candidate not in accounts:
            accounts.append(candidate)

    token_decimals: dict[str, int | None] = {}
    for token in watch_tokens:
        dec_lines = _probe_call(fork_url, token, "decimals()(uint8)")
        if dec_lines:
            try:
                token_decimals[token] = _parse_cast_uint(dec_lines[0])
            except ValueError:
                token_decimals[token] = None
        else:
            token_decimals[token] = None

    before = _snapshot_balances(fork_url, accounts, watch_tokens)
    snapshot_id: Any = None
    if revert_after:
        snapshot_id = _rpc(fork_url, "evm_snapshot", [])

    impersonated = False
    gas_funded = False
    try:
        _rpc(fork_url, "anvil_impersonateAccount", [from_addr])
        impersonated = True

        if fund_gas and before[from_addr]["ETH"] < GAS_FUND_THRESHOLD_WEI:
            funded_total = before[from_addr]["ETH"] + GAS_FUND_ADD_WEI
            _rpc(fork_url, "anvil_setBalance", [from_addr, hex(funded_total)])
            gas_funded = True

        argv = [
            "cast",
            "send",
            "--unlocked",
            "--from",
            from_addr,
            "--rpc-url",
            fork_url,
            "--json",
            to_addr,
        ]
        if signature:
            argv.append(signature)
            argv.extend(call_args)
        elif data:
            argv.append(data)
        if value != "":
            argv.extend(["--value", value])

        proc = _run(argv, 120.0)
        if proc.returncode != 0:
            raise HelperError((proc.stderr or proc.stdout).strip() or "cast send failed")

        try:
            receipt_obj = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise HelperError(
                f"failed to parse cast send JSON receipt: {proc.stdout[:200]}"
            ) from exc
        receipt = _as_dict(receipt_obj) or {}

        after = _snapshot_balances(fork_url, accounts, watch_tokens)
        diff = _compute_balance_diff(before, after, token_decimals)

        tx_hash = str(receipt.get("transactionHash", ""))
        trace_tail: str | None = None
        if want_trace and tx_hash:
            trace_proc = _run(["cast", "run", tx_hash, "--rpc-url", fork_url], 120.0)
            trace_tail = ((trace_proc.stdout or "") + (trace_proc.stderr or ""))[-TRACE_TAIL_CHARS:]
    finally:
        if impersonated:
            with contextlib.suppress(HelperError):
                _rpc(fork_url, "anvil_stopImpersonatingAccount", [from_addr])
        if revert_after and snapshot_id is not None:
            with contextlib.suppress(HelperError):
                _rpc(fork_url, "evm_revert", [snapshot_id])

    logs = _as_list(receipt.get("logs"))
    result: dict[str, Any] = {
        "tx_hash": tx_hash,
        "status": receipt.get("status"),
        "gasUsed": receipt.get("gasUsed"),
        "logs_count": len(logs) if logs is not None else 0,
        "gas_funded": gas_funded,
        "reverted_after": revert_after,
        "diff": diff,
    }
    if trace_tail is not None:
        result["trace"] = trace_tail
    return result


# ---------------------------------------------------------------------------
# 9. Slither static analysis
# ---------------------------------------------------------------------------


def _format_slither_element(element: dict[str, Any]) -> str:
    name = str(element.get("name", ""))
    mapping = _as_dict(element.get("source_mapping"))
    if mapping is None:
        return f"{name}@:0"
    filename = str(
        mapping.get("filename_relative")
        or mapping.get("filename_short")
        or mapping.get("filename_absolute")
        or ""
    )
    lines = _as_list(mapping.get("lines"))
    line = lines[0] if lines else 0
    return f"{name}@{filename}:{line}"


def _parse_slither_json(raw: str) -> dict[str, Any] | None:
    stripped = raw.strip()
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start == -1 or end <= start:
            return None
        try:
            parsed = json.loads(stripped[start : end + 1])
        except json.JSONDecodeError:
            return None
    return _as_dict(parsed)


def cmd_slither(args: dict[str, Any]) -> dict[str, Any]:
    path_raw = args.get("path")
    if not isinstance(path_raw, str) or not path_raw.strip():
        raise HelperError("path must be a non-empty string")
    target_path = path_raw.strip()

    argv = ["slither", target_path, "--json", "-"]
    detectors_list = _as_list(args.get("detectors"))
    if detectors_list:
        argv.extend(["--detect", ",".join(str(d) for d in detectors_list)])
    elif isinstance(args.get("detectors"), str) and str(args["detectors"]).strip():
        argv.extend(["--detect", str(args["detectors"]).strip()])

    # slither takes a project directory or a single .sol file; run from the directory.
    workdir = str(Path(target_path).parent) if target_path.endswith(".sol") else target_path
    proc = _run(argv, 300.0, cwd=workdir)
    parsed = _parse_slither_json(proc.stdout)
    if parsed is None:
        err_msg = (proc.stderr or proc.stdout).strip()[
            -2000:
        ] or f"slither exited {proc.returncode}"
        return {"findings": [], "counts": {}, "error": err_msg}

    results_dict = _as_dict(parsed.get("results")) or {}
    raw_detectors = _as_list(results_dict.get("detectors")) or []

    findings: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for det_obj in raw_detectors:
        det = _as_dict(det_obj)
        if det is None:
            continue
        impact = str(det.get("impact", "Informational"))
        counts[impact] = counts.get(impact, 0) + 1
        elements_raw = _as_list(det.get("elements")) or []
        elements: list[str] = []
        for el_obj in elements_raw:
            el_dict = _as_dict(el_obj)
            if el_dict is not None:
                elements.append(_format_slither_element(el_dict))
        findings.append(
            {
                "check": str(det.get("check", "")),
                "impact": impact,
                "confidence": str(det.get("confidence", "")),
                "description": str(det.get("description", "")).strip()[:300],
                "elements": elements,
            }
        )

    findings.sort(key=lambda item: _IMPACT_ORDER.get(item["impact"], 99))
    result: dict[str, Any] = {
        "findings": findings[:MAX_SLITHER_FINDINGS],
        "counts": counts,
    }
    if parsed.get("error"):
        result["error"] = str(parsed["error"])
    elif not parsed.get("success", True) and proc.stderr.strip():
        result["error"] = proc.stderr.strip()[-1000:]
    return result


# ---------------------------------------------------------------------------
# 10. Forge PoC runner
# ---------------------------------------------------------------------------


def _ensure_poc_project(poc_dir: Path) -> bool:
    if (poc_dir / "foundry.toml").exists():
        return True
    poc_dir.mkdir(parents=True, exist_ok=True)
    init_proc = _run(["forge", "init", "--no-git", "--quiet", str(poc_dir)], 120.0)
    if init_proc.returncode == 0 and (poc_dir / "foundry.toml").exists():
        return True
    (poc_dir / "src").mkdir(parents=True, exist_ok=True)
    (poc_dir / "test").mkdir(parents=True, exist_ok=True)
    (poc_dir / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\n',
        encoding="utf-8",
    )
    return False


def cmd_forge_poc(args: dict[str, Any]) -> dict[str, Any]:
    _, fork_url, _ = _resolve_fork_target(args)
    name = args.get("name")
    if not isinstance(name, str) or not _POC_NAME_RE.match(name):
        raise HelperError("invalid PoC test name: must match ^[A-Za-z0-9_]{1,64}$")
    test_source = args.get("test_source")
    if not isinstance(test_source, str) or not test_source.strip():
        raise HelperError("test_source must be a non-empty Solidity string")

    verbosity = max(1, min(5, int(args.get("verbosity", 3))))
    match_test = str(args.get("match_test") or "").strip()

    poc_dir = _poc_dir()
    forge_std_ok = _ensure_poc_project(poc_dir)
    test_dir = poc_dir / "test"
    test_dir.mkdir(parents=True, exist_ok=True)
    test_file = test_dir / f"{name}.t.sol"
    test_file.write_text(test_source, encoding="utf-8")

    argv = [
        "forge",
        "test",
        "--fork-url",
        fork_url,
        "--match-path",
        f"test/{name}.t.sol",
        "-" + "v" * verbosity,
    ]
    if match_test:
        argv.extend(["--match-test", match_test])

    proc = _run(argv, 600.0, cwd=poc_dir)
    combined = (proc.stdout or "") + (proc.stderr or "")
    result: dict[str, Any] = {
        "passed": proc.returncode == 0,
        "exit_code": proc.returncode,
        "output_tail": combined[-FORGE_OUTPUT_TAIL_CHARS:],
    }
    if not forge_std_ok:
        result["warning"] = (
            "forge init failed; created minimal foundry.toml (forge-std unavailable)"
        )
    return result


# ---------------------------------------------------------------------------
# Command dispatch & CLI entry point
# ---------------------------------------------------------------------------

COMMANDS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "fork_start": cmd_fork_start,
    "fork_status": cmd_fork_status,
    "fork_stop": cmd_fork_stop,
    "fork_reset": cmd_fork_reset,
    "call": cmd_call,
    "inspect": cmd_inspect,
    "storage": cmd_storage,
    "privileges": cmd_privileges,
    "decode_calldata": cmd_decode_calldata,
    "decode_tx": cmd_decode_tx,
    "simulate": cmd_simulate,
    "slither": cmd_slither,
    "forge_poc": cmd_forge_poc,
}


def dispatch(command: str, args: dict[str, Any]) -> dict[str, Any]:
    """Execute ``command`` and return the JSON response envelope."""
    handler = COMMANDS.get(command)
    if handler is None:
        return {"ok": False, "error": f"unknown command: {command}"}
    try:
        result = handler(args)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, **result}


def main(argv: Sequence[str] | None = None) -> int:
    cli_args = list(sys.argv[1:] if argv is None else argv)
    if len(cli_args) < 1:
        payload: dict[str, Any] = {
            "ok": False,
            "error": "usage: sandbox_helper.py <command> '<json-args>'",
        }
        sys.stdout.write(json.dumps(payload) + "\n")
        return 0

    command = cli_args[0]
    raw_json = cli_args[1] if len(cli_args) > 1 else "{}"
    try:
        parsed_raw = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": f"invalid JSON args: {exc}"}) + "\n")
        return 0
    parsed_args = _as_dict(parsed_raw)
    if parsed_args is None:
        sys.stdout.write(json.dumps({"ok": False, "error": "JSON args must be an object"}) + "\n")
        return 0

    response = dispatch(command, parsed_args)
    sys.stdout.write(json.dumps(response) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
