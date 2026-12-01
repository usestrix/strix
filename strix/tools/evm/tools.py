"""Host-side FunctionTools for native EVM analysis in the Strix sandbox.

All state-changing EVM operations run strictly against a local Anvil fork
started by ``evm_fork`` (loopback ``127.0.0.1``) using Anvil account
impersonation. Public RPC URLs are used strictly read-only, and no tool
accepts private keys, mnemonics, or live signers.
"""

from __future__ import annotations

import contextlib
import importlib
import importlib.resources
import io
import json
import logging
import re
import weakref
from pathlib import Path
from typing import Any, Literal, Protocol, cast
from urllib.parse import urlsplit

from agents import RunContextWrapper, function_tool


logger = logging.getLogger(__name__)


_HELPER_LOCAL_PATH = Path(__file__).parent / "sandbox_helper.py"
# Path inside the sandbox container, not on the host.
# Sandbox writes are confined to the workspace (paths outside it are rejected by the
# session), so the helper lives next to the staged EVM sources under /workspace/evm.
_HELPER_REMOTE_PATH = Path("/workspace/evm/.helper/strix_evm_helper.py")

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_TX_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_FORK_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_POC_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_HEX_DATA_RE = re.compile(r"^0x[0-9a-fA-F]*$")
_HEX_NONEMPTY_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_SLOT_RE = re.compile(r"^(?:0x[0-9a-fA-F]{1,64}|[0-9]+)$")
_BLOCK_NUM_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|[0-9]+)$")
_BLOCK_TAGS = frozenset({"latest", "earliest", "pending", "safe", "finalized"})

_STDERR_TAIL_CHARS = 2000
_STDOUT_TAIL_CHARS = 1000

_UPLOADED_SESSION_IDS: set[int] = set()


class _ExecResult(Protocol):
    stdout: bytes
    stderr: bytes
    exit_code: int

    def ok(self) -> bool: ...


class _SandboxSession(Protocol):
    async def exec(
        self,
        *command: str | Path,
        timeout: float | None = None,
        shell: bool | list[str] = True,
    ) -> _ExecResult: ...

    async def write(self, path: Path, data: io.IOBase) -> Any: ...


class _FetchAndStageSourceFn(Protocol):
    async def __call__(
        self,
        session: Any,
        address: str,
        chain_id: int,
    ) -> dict[str, Any]: ...


class _RecordAssetEntryFn(Protocol):
    def __call__(
        self,
        kind: str,
        value: str,
        source: str,
        details: str = "",
        user: str = "",
        linked_to: list[str] | None = None,
        key_material_recoverable: bool = False,
        recorded_by: str | None = None,
    ) -> dict[str, Any]: ...


def _json_dumps(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, default=str)


def _error_json(message: str, **extra: Any) -> str:
    payload: dict[str, Any] = {
        "ok": False,
        "error": message,
        **{k: v for k, v in extra.items() if v not in ("", None)},
    }
    return _json_dumps(payload)


def _first_error(*errors: str | None) -> str | None:
    for err in errors:
        if err is not None:
            return err
    return None


def _context_dict(ctx: RunContextWrapper[Any]) -> dict[str, Any]:
    raw: Any = ctx.context
    if isinstance(raw, dict):
        return cast("dict[str, Any]", raw)
    return {}


def _get_sandbox_session(ctx: RunContextWrapper[Any]) -> _SandboxSession | None:
    session: Any = _context_dict(ctx).get("sandbox_session")
    if session is None:
        return None
    return cast("_SandboxSession", session)


def _caller_identity(ctx: RunContextWrapper[Any]) -> str | None:
    inner = _context_dict(ctx)
    raw_agent_id = inner.get("agent_id")
    agent_id = raw_agent_id if isinstance(raw_agent_id, str) and raw_agent_id else None
    coordinator: Any = inner.get("coordinator")
    if agent_id is not None and coordinator is not None:
        raw_names: Any = getattr(coordinator, "names", None)
        if isinstance(raw_names, dict):
            names = cast("dict[str, Any]", raw_names)
            raw_name = names.get(agent_id)
            if isinstance(raw_name, str) and raw_name:
                return raw_name
    return agent_id


def _load_helper_bytes() -> bytes:
    if _HELPER_LOCAL_PATH.is_file():
        return _HELPER_LOCAL_PATH.read_bytes()
    package_name = __package__ or "strix.tools.evm"
    resource = importlib.resources.files(package_name).joinpath("sandbox_helper.py")
    return resource.read_bytes()


async def _ensure_helper_uploaded(session: _SandboxSession) -> None:
    session_id = id(session)
    if session_id in _UPLOADED_SESSION_IDS:
        return
    helper_bytes = _load_helper_bytes()
    await session.write(_HELPER_REMOTE_PATH, io.BytesIO(helper_bytes))
    _UPLOADED_SESSION_IDS.add(session_id)
    with contextlib.suppress(TypeError):
        weakref.finalize(session, _UPLOADED_SESSION_IDS.discard, session_id)


def _parse_json_object(raw: str) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        decoded: Any = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if isinstance(decoded, dict):
        return cast("dict[str, Any]", decoded)
    return None


def _interpret_helper_result(
    command: str,
    result: _ExecResult,
) -> tuple[str, dict[str, Any] | None]:
    stdout = result.stdout.decode("utf-8", errors="replace").strip()
    stderr = result.stderr.decode("utf-8", errors="replace").strip()
    parsed = _parse_json_object(stdout)

    if result.ok():
        if parsed is not None:
            return stdout, parsed
        return (
            _error_json(
                f"EVM helper command '{command}' returned non-JSON output",
                stderr=stderr[-_STDERR_TAIL_CHARS:],
                stdout=stdout[-_STDOUT_TAIL_CHARS:],
            ),
            None,
        )

    if parsed is not None and parsed.get("ok") is False:
        if stderr and "stderr" not in parsed:
            merged = {**parsed, "stderr": stderr[-_STDERR_TAIL_CHARS:]}
            return _json_dumps(merged), merged
        return stdout, parsed

    return (
        _error_json(
            f"EVM helper command '{command}' exited with status {result.exit_code}",
            stderr=stderr[-_STDERR_TAIL_CHARS:],
            stdout=stdout[-_STDOUT_TAIL_CHARS:],
        ),
        None,
    )


async def _run_helper(
    session: _SandboxSession,
    command: str,
    args: dict[str, Any],
    *,
    timeout: float,
) -> tuple[str, dict[str, Any] | None]:
    try:
        await _ensure_helper_uploaded(session)
    except Exception as exc:  # noqa: BLE001
        return _error_json(f"Failed to upload EVM sandbox helper: {exc}"), None

    try:
        result = await session.exec(
            "python3",
            str(_HELPER_REMOTE_PATH),
            command,
            json.dumps(args, ensure_ascii=False),
            timeout=timeout,
            shell=False,
        )
    except Exception as exc:  # noqa: BLE001
        return _error_json(f"EVM helper command '{command}' failed: {exc}"), None

    return _interpret_helper_result(command, result)


def _validate_address(value: str, field: str = "address") -> str | None:
    if not _ADDRESS_RE.fullmatch(value):
        return f"Invalid {field}: expected 0x-prefixed 40-hex-char EVM address, got {value!r}"
    return None


def _validate_tx_hash(value: str) -> str | None:
    if not _TX_HASH_RE.fullmatch(value):
        return f"Invalid tx_hash: expected 0x-prefixed 64-hex-char hash, got {value!r}"
    return None


def _validate_fork_name(name: str, field: str = "name") -> str | None:
    if not _FORK_NAME_RE.fullmatch(name):
        return (
            f"Invalid {field}: expected 1-64 characters matching [A-Za-z0-9_-] "
            f"(named local fork only), got {name!r}"
        )
    return None


def _validate_poc_name(name: str) -> str | None:
    if not _POC_NAME_RE.fullmatch(name):
        return f"Invalid name: expected 1-64 characters matching [A-Za-z0-9_], got {name!r}"
    return None


def _validate_http_url(url: str, field: str = "rpc_url") -> str | None:
    if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return f"Invalid {field}: expected http(s) URL, got {url!r}"
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return f"Invalid {field}: expected http(s) URL with hostname, got {url!r}"
    return None


def _validate_rpc(rpc: str) -> str | None:
    if rpc == "fork":
        return None
    if rpc.startswith("fork:"):
        fork_name = rpc.removeprefix("fork:")
        if not _FORK_NAME_RE.fullmatch(fork_name):
            return f"Invalid rpc fork reference {rpc!r}: fork name must match [A-Za-z0-9_-]{{1,64}}"
        return None
    if _validate_http_url(rpc, field="rpc") is None:
        return None
    return f"Invalid rpc {rpc!r}: expected 'fork', 'fork:<name>', or an http(s) URL"


def _validate_block_ref(block: str, field: str = "block") -> str | None:
    cleaned = block.strip()
    if not cleaned:
        return None
    if cleaned in _BLOCK_TAGS or _BLOCK_NUM_RE.fullmatch(cleaned):
        return None
    return (
        f"Invalid {field}: expected decimal/hex block number or tag "
        f"({', '.join(sorted(_BLOCK_TAGS))}), got {block!r}"
    )


def _validate_address_list(values: list[str] | None, field: str) -> str | None:
    if not values:
        return None
    for idx, addr in enumerate(values):
        err = _validate_address(addr, field=f"{field}[{idx}]")
        if err is not None:
            return err
    return None


def _validate_storage_slots(slots: list[str] | None) -> tuple[list[str], str | None]:
    if not slots:
        return [], None
    cleaned: list[str] = []
    for idx, slot in enumerate(slots):
        item = slot.strip()
        if not _SLOT_RE.fullmatch(item):
            return (
                [],
                f"Invalid storage_slots[{idx}]: expected hex (0x...) or decimal slot, got {slot!r}",
            )
        cleaned.append(item)
    return cleaned, None


def _extract_storage_payload(storage_parsed: dict[str, Any]) -> Any:
    keys = set(storage_parsed.keys()) - {"ok"}
    if keys == {"storage"}:
        return storage_parsed["storage"]
    if keys == {"slots"}:
        return storage_parsed["slots"]
    return {k: v for k, v in storage_parsed.items() if k != "ok"}


def _build_fork_start_request(
    *,
    name: str,
    rpc_url: str,
    block: int,
    chain_id: int,
) -> tuple[str, dict[str, Any], float] | str:
    err = _first_error(
        f"Invalid block: expected non-negative integer, got {block}" if block < 0 else None,
        f"Invalid chain_id: expected non-negative integer, got {chain_id}"
        if chain_id < 0
        else None,
        _validate_http_url(rpc_url, field="rpc_url") if rpc_url else None,
    )
    if err is not None:
        return err
    start_args: dict[str, Any] = {"name": name}
    if rpc_url:
        start_args["rpc_url"] = rpc_url
    if block > 0:
        start_args["block"] = block
    if chain_id > 0:
        start_args["chain_id"] = chain_id
    return "fork_start", start_args, 90.0


def _build_fork_request(
    *,
    action: str,
    rpc_url: str,
    block: int,
    chain_id: int,
    name: str,
) -> tuple[str, dict[str, Any], float] | str:
    if action == "status":
        return "fork_status", {}, 30.0
    if err := _validate_fork_name(name):
        return err
    if action == "stop":
        return "fork_stop", {"name": name}, 30.0
    if action == "reset":
        reset_args: dict[str, Any] = {"name": name, **({"block": block} if block > 0 else {})}
        return (
            f"Invalid block: expected non-negative integer, got {block}"
            if block < 0
            else ("fork_reset", reset_args, 45.0)
        )
    if action == "start":
        return _build_fork_start_request(name=name, rpc_url=rpc_url, block=block, chain_id=chain_id)
    return f"Invalid action: {action!r}"


def _record_privilege_edges(
    parsed: dict[str, Any],
    *,
    address: str,
    recorded_by: str | None,
) -> None:
    raw_graph: Any = parsed.get("graph")
    if not isinstance(raw_graph, dict):
        return
    graph = cast("dict[str, Any]", raw_graph)
    raw_edges: Any = graph.get("edges")
    if not isinstance(raw_edges, list) or not raw_edges:
        return

    try:
        mod = importlib.import_module("strix.tools.web3_assets.tools")
        record_fn = cast("_RecordAssetEntryFn", mod.record_asset_entry)
    except (ImportError, AttributeError):
        logger.debug("web3_assets module unavailable; skipping privilege edge recording")
        return

    raw_subject: Any = graph.get("address")
    subject = raw_subject if isinstance(raw_subject, str) and raw_subject else address

    for raw_edge in cast("list[object]", raw_edges):
        if not isinstance(raw_edge, dict):
            continue
        edge = cast("dict[str, Any]", raw_edge)
        edge_kind = str(edge.get("kind", "")).strip()
        contract = str(edge.get("contract", "")).strip()
        detail = str(edge.get("detail", "")).strip()
        if not edge_kind and not contract:
            continue

        value = f"{subject}:{edge_kind}:{contract}" if contract else f"{subject}:{edge_kind}"
        if detail and edge_kind == "role":
            value = f"{value}:{detail}"
        if contract and detail:
            details = f"{edge_kind} on {contract}: {detail}"
        elif contract:
            details = f"{edge_kind} on {contract}"
        else:
            details = detail or edge_kind

        try:
            record_fn(
                kind="privilege",
                value=value,
                source="evm_address_privileges",
                details=details,
                linked_to=[subject],
                recorded_by=recorded_by,
            )
        except Exception:  # noqa: BLE001
            logger.warning(
                "Failed to record privilege edge %s for %s",
                value,
                subject,
                exc_info=True,
            )


@function_tool(timeout=120)
async def evm_fork(
    ctx: RunContextWrapper[Any],
    action: Literal["start", "status", "stop", "reset"],
    rpc_url: str = "",
    block: int = 0,
    chain_id: int = 0,
    name: str = "default",
) -> str:
    """Manage local Anvil EVM forks inside the sandbox.

    State changes are allowed ONLY on a local Anvil fork started by this tool
    (loopback ``127.0.0.1``) using account impersonation — never real private
    keys or mnemonics. Any upstream ``rpc_url`` is used strictly read-only to
    populate fork state.

    Args:
        action: Lifecycle operation — ``"start"``, ``"status"``, ``"stop"``,
            or ``"reset"``.
        rpc_url: Optional upstream ``http(s)://`` RPC URL to fork from
            (read-only, used with ``action="start"``). Omit for a fresh local
            chain.
        block: Optional upstream block number to pin when starting or
            resetting the fork (``0`` means latest / default).
        chain_id: Optional chain ID override when starting a fork (``0``
            uses the upstream or Anvil default).
        name: Logical fork name (1-64 chars ``[A-Za-z0-9_-]``), defaults to
            ``"default"``.
    """
    session = _get_sandbox_session(ctx)
    if session is None:
        return _error_json("No sandbox_session available in tool context")

    built = _build_fork_request(
        action=action,
        rpc_url=rpc_url,
        block=block,
        chain_id=chain_id,
        name=name,
    )
    if isinstance(built, str):
        return _error_json(built)

    command, args, timeout = built
    raw, _ = await _run_helper(session, command, args, timeout=timeout)
    return raw


@function_tool(timeout=90)
async def evm_inspect_contract(
    ctx: RunContextWrapper[Any],
    address: str,
    rpc: str = "fork",
    storage_slots: list[str] | None = None,
) -> str:
    """Inspect an EVM contract's bytecode, proxy slots, admin/role probes, and optional storage.

    Strictly read-only against both public RPC URLs and local Anvil forks. No
    transactions are sent and no private keys are ever used; any state-changing
    follow-up must happen on a local fork via impersonation only.

    Args:
        address: Target contract address (``0x`` + 40 hex characters).
        rpc: Target RPC — ``"fork"``, ``"fork:<name>"``, or a read-only
            ``http(s)://`` URL.
        storage_slots: Optional list of storage slot indices (``0x...`` hex
            or decimal strings) to read in addition to the standard proxy and
            access-control probes.
    """
    session = _get_sandbox_session(ctx)
    if session is None:
        return _error_json("No sandbox_session available in tool context")

    cleaned_slots, slot_err = _validate_storage_slots(storage_slots)
    if err := _first_error(_validate_address(address), _validate_rpc(rpc), slot_err):
        return _error_json(err)

    raw, parsed = await _run_helper(
        session,
        "inspect",
        {"rpc": rpc, "address": address},
        timeout=60.0,
    )
    if not cleaned_slots or parsed is None or parsed.get("ok") is not True:
        return raw

    _, storage_parsed = await _run_helper(
        session,
        "storage",
        {"rpc": rpc, "address": address, "slots": cleaned_slots},
        timeout=30.0,
    )
    if storage_parsed is not None and storage_parsed.get("ok") is True:
        return _json_dumps({**parsed, "storage": _extract_storage_payload(storage_parsed)})
    storage_error = (
        storage_parsed.get("error", "Failed to read storage slots")
        if storage_parsed is not None
        else "Failed to read storage slots"
    )
    return _json_dumps({**parsed, "storage_error": storage_error})


@function_tool(timeout=45)
async def evm_call(
    ctx: RunContextWrapper[Any],
    to: str,
    signature: str,
    args: list[str] | None = None,
    rpc: str = "fork",
    block: str = "",
) -> str:
    """Execute a read-only ``eth_call`` against a contract using ``cast call``.

    Public RPC URLs are strictly read-only and never mutated; state-changing
    execution is fork-only via Anvil impersonation and never uses real keys.

    Args:
        to: Contract address to call (``0x`` + 40 hex characters).
        signature: Solidity function signature with optional return types,
            e.g. ``"balanceOf(address)(uint256)"``.
        args: Optional list of string-encoded call arguments matching the
            signature.
        rpc: Target RPC — ``"fork"``, ``"fork:<name>"``, or a read-only
            ``http(s)://`` URL.
        block: Optional block number or tag (e.g. ``"latest"``, ``"19000000"``)
            to evaluate against.
    """
    session = _get_sandbox_session(ctx)
    if session is None:
        return _error_json("No sandbox_session available in tool context")

    sig_err = (
        "Invalid signature: function signature must be non-empty" if not signature.strip() else None
    )
    if err := _first_error(
        _validate_address(to, field="to"),
        sig_err,
        _validate_rpc(rpc),
        _validate_block_ref(block),
    ):
        return _error_json(err)

    payload: dict[str, Any] = {
        "rpc": rpc,
        "to": to,
        "signature": signature.strip(),
        "args": list(args or []),
    }
    if block.strip():
        payload["block"] = block.strip()

    raw, _ = await _run_helper(session, "call", payload, timeout=30.0)
    return raw


@function_tool(timeout=240)
async def evm_address_privileges(
    ctx: RunContextWrapper[Any],
    address: str,
    rpc: str = "fork",
    from_block: int = 0,
    to_block: str = "latest",
    contracts: list[str] | None = None,
    tokens: list[str] | None = None,
) -> str:
    """Enumerate an address's on-chain privileges, approvals, roles, and ownerships.

    Read-only against both public RPC URLs and local Anvil forks (never sends
    transactions, never uses real keys; state-changing follow-up is fork-only
    via impersonation). On success, each discovered privilege graph edge is
    automatically recorded in the shared Web3 asset map as ``kind="privilege"``.

    Args:
        address: Subject EVM address (``0x`` + 40 hex characters).
        rpc: Target RPC — ``"fork"``, ``"fork:<name>"``, or a read-only
            ``http(s)://`` URL.
        from_block: Starting block number for event log scanning (``>= 0``).
        to_block: Ending block number or tag (default ``"latest"``).
        contracts: Optional list of contract addresses to directly probe for
            owner, Safe owner/module, EIP-1967 proxy admin, and default admin
            role membership.
        tokens: Optional list of ERC-20 token addresses to check balances and
            allowances toward ``contracts``.
    """
    session = _get_sandbox_session(ctx)
    if session is None:
        return _error_json("No sandbox_session available in tool context")

    from_block_err = (
        f"Invalid from_block: expected non-negative integer, got {from_block}"
        if from_block < 0
        else None
    )
    if err := _first_error(
        _validate_address(address),
        _validate_rpc(rpc),
        from_block_err,
        _validate_block_ref(to_block, field="to_block"),
        _validate_address_list(contracts, field="contracts"),
        _validate_address_list(tokens, field="tokens"),
    ):
        return _error_json(err)

    payload: dict[str, Any] = {
        "rpc": rpc,
        "address": address,
        "from_block": from_block,
        "to_block": to_block.strip() or "latest",
        "contracts": list(contracts or []),
        "tokens": list(tokens or []),
    }
    raw, parsed = await _run_helper(session, "privileges", payload, timeout=180.0)
    if parsed is not None and parsed.get("ok") is True:
        _record_privilege_edges(
            parsed,
            address=address,
            recorded_by=_caller_identity(ctx),
        )
    return raw


@function_tool(timeout=45)
async def evm_decode(
    ctx: RunContextWrapper[Any],
    data: str = "",
    tx_hash: str = "",
    signature: str = "",
    rpc: str = "fork",
) -> str:
    """Decode raw EVM calldata or a transaction and its event logs.

    Strictly read-only; public RPC URLs are never mutated, no real keys are
    accepted, and any state changes must happen on a local Anvil fork via
    impersonation only. Provide either ``data`` or ``tx_hash`` (not both).

    Args:
        data: Raw ``0x``-prefixed hex calldata to decode via ``signature`` or
            4byte lookup.
        tx_hash: ``0x``-prefixed 64-hex-character transaction hash to fetch
            and decode from ``rpc``.
        signature: Optional Solidity function signature for decoding ``data``
            without a 4byte lookup.
        rpc: Target RPC when decoding ``tx_hash`` — ``"fork"``,
            ``"fork:<name>"``, or a read-only ``http(s)://`` URL.
    """
    session = _get_sandbox_session(ctx)
    if session is None:
        return _error_json("No sandbox_session available in tool context")

    cleaned_data = data.strip()
    cleaned_hash = tx_hash.strip()
    if bool(cleaned_data) == bool(cleaned_hash):
        return _error_json("Provide exactly one of 'data' or 'tx_hash'")

    if cleaned_hash:
        if err := _first_error(_validate_tx_hash(cleaned_hash), _validate_rpc(rpc)):
            return _error_json(err)
        raw, _ = await _run_helper(
            session,
            "decode_tx",
            {"rpc": rpc, "tx_hash": cleaned_hash},
            timeout=30.0,
        )
        return raw

    if not _HEX_NONEMPTY_RE.fullmatch(cleaned_data):
        return _error_json(f"Invalid data: expected 0x-prefixed hex calldata, got {data!r}")
    decode_args: dict[str, Any] = {"data": cleaned_data}
    if signature.strip():
        decode_args["signature"] = signature.strip()
    raw, _ = await _run_helper(session, "decode_calldata", decode_args, timeout=30.0)
    return raw


@function_tool(timeout=120)
async def evm_simulate(
    ctx: RunContextWrapper[Any],
    from_address: str,
    to: str,
    signature: str = "",
    args: list[str] | None = None,
    data: str = "",
    value: str = "0",
    watch_tokens: list[str] | None = None,
    watch_accounts: list[str] | None = None,
    revert_after: bool = False,
    trace: bool = False,
    fork: str = "default",
) -> str:
    """Simulate a transaction on a local Anvil fork via account impersonation.

    Fork-only state changes: refuses any non-fork target and runs exclusively
    against a local Anvil fork started by ``evm_fork``. Uses Anvil
    impersonation only — never real private keys or mnemonics; public RPC URLs
    remain strictly read-only.

    Args:
        from_address: Sender address to impersonate on the fork (``0x`` + 40
            hex characters).
        to: Destination contract or EOA address (``0x`` + 40 hex characters).
        signature: Optional Solidity function signature (e.g.
            ``"transfer(address,uint256)"``). Mutually exclusive with ``data``.
        args: Optional list of string arguments for ``signature``.
        data: Optional raw ``0x``-prefixed hex calldata. Mutually exclusive
            with ``signature``.
        value: ETH value to send in wei or ``cast`` unit syntax (default
            ``"0"``).
        watch_tokens: Optional ERC-20 token addresses to track balance diffs
            for before and after execution.
        watch_accounts: Optional additional addresses (beyond ``from_address``
            and ``to``) to include in ETH/token balance diffs.
        revert_after: If ``True``, snapshot before execution and revert the
            fork afterward.
        trace: If ``True``, include a ``cast run`` execution trace tail.
        fork: Name of a running local Anvil fork started by ``evm_fork``
            (default ``"default"``).
    """
    session = _get_sandbox_session(ctx)
    if session is None:
        return _error_json("No sandbox_session available in tool context")

    cleaned_sig = signature.strip()
    cleaned_data = data.strip()
    calldata_err = (
        "Provide either 'signature' or 'data', not both"
        if cleaned_sig and cleaned_data
        else (
            f"Invalid data: expected 0x-prefixed hex string, got {data!r}"
            if cleaned_data and not _HEX_DATA_RE.fullmatch(cleaned_data)
            else None
        )
    )
    if err := _first_error(
        _validate_address(from_address, field="from_address"),
        _validate_address(to, field="to"),
        _validate_fork_name(fork, field="fork"),
        calldata_err,
        _validate_address_list(watch_tokens, field="watch_tokens"),
        _validate_address_list(watch_accounts, field="watch_accounts"),
    ):
        return _error_json(err)

    payload: dict[str, Any] = {
        "fork": fork,
        "from": from_address,
        "to": to,
        "args": list(args or []),
        "value": value.strip() or "0",
        "watch_tokens": list(watch_tokens or []),
        "watch_accounts": list(watch_accounts or []),
        "revert_after": revert_after,
        "trace": trace,
        "fund_gas": True,
    }
    if cleaned_sig:
        payload["signature"] = cleaned_sig
    if cleaned_data:
        payload["data"] = cleaned_data

    raw, _ = await _run_helper(session, "simulate", payload, timeout=90.0)
    return raw


@function_tool(timeout=90)
async def evm_fetch_source(
    ctx: RunContextWrapper[Any],
    address: str,
    chain_id: int,
) -> str:
    """Fetch verified contract source and ABI from Sourcify/Etherscan and stage it in the sandbox.

    Strictly read-only metadata retrieval (never sends transactions, never uses
    real keys; any follow-up execution is fork-only via impersonation and
    public RPCs remain read-only). Files are staged under
    ``/workspace/evm/sources/<chain_id>/<address lower>/``.

    Args:
        address: Verified contract address (``0x`` + 40 hex characters).
        chain_id: Positive EIP-155 chain ID (e.g. ``1`` for Ethereum mainnet).
    """
    session = _get_sandbox_session(ctx)
    if session is None:
        return _error_json("No sandbox_session available in tool context")

    chain_err = (
        f"Invalid chain_id: expected positive integer, got {chain_id}" if chain_id <= 0 else None
    )
    if err := _first_error(_validate_address(address), chain_err):
        return _error_json(err)

    try:
        mod = importlib.import_module("strix.tools.evm.source")
        fetch_fn = cast("_FetchAndStageSourceFn", mod.fetch_and_stage_source)
    except (ImportError, AttributeError) as exc:
        return _error_json(f"EVM source fetcher module is unavailable: {exc}")

    try:
        result = await fetch_fn(session, address, chain_id)
    except Exception as exc:  # noqa: BLE001
        return _error_json(f"Failed to fetch contract source: {exc}")

    return _json_dumps(result)


@function_tool(timeout=300)
async def evm_slither(
    ctx: RunContextWrapper[Any],
    path: str = "",
    address: str = "",
    chain_id: int = 0,
) -> str:
    """Run Slither static analysis on local or staged Solidity contract source.

    Pure offline static analysis inside the sandbox (read-only; never touches
    public RPCs or real keys; dynamic verification is fork-only via
    impersonation). Provide either ``path`` or ``address`` + ``chain_id``.

    Args:
        path: Directory or Solidity file path inside the sandbox to analyze.
        address: Optional contract address previously staged by
            ``evm_fetch_source``; resolves to
            ``/workspace/evm/sources/<chain_id>/<address lower>``.
        chain_id: Positive EIP-155 chain ID, required when ``address`` is
            provided.
    """
    session = _get_sandbox_session(ctx)
    if session is None:
        return _error_json("No sandbox_session available in tool context")

    cleaned_address = address.strip()
    cleaned_path = path.strip()

    if cleaned_address:
        chain_err = (
            f"Invalid chain_id: positive chain_id is required with address, got {chain_id}"
            if chain_id <= 0
            else None
        )
        if err := _first_error(_validate_address(cleaned_address), chain_err):
            return _error_json(err)
        target_path = f"/workspace/evm/sources/{chain_id}/{cleaned_address.lower()}"
    elif cleaned_path:
        if "\x00" in cleaned_path:
            return _error_json("Invalid path: must not contain null bytes")
        target_path = cleaned_path
    else:
        return _error_json("Provide either 'path' or 'address' (with 'chain_id')")

    raw, _ = await _run_helper(session, "slither", {"path": target_path}, timeout=240.0)
    return raw


@function_tool(timeout=660)
async def evm_forge_poc(
    ctx: RunContextWrapper[Any],
    name: str,
    test_source: str,
    fork: str = "default",
    match_test: str = "",
) -> str:
    """Write and run a Foundry PoC test against a local Anvil fork.

    Fork-only state changes: executes strictly against a local Anvil fork
    started by ``evm_fork`` using Foundry cheatcodes / impersonation (e.g.
    ``vm.prank``) — never real private keys or mnemonics, and never broadcasts
    to public RPCs (public RPCs are strictly read-only).

    Args:
        name: Test file stem (1-64 characters matching ``[A-Za-z0-9_]``),
            written to ``/workspace/evm/poc/test/<name>.t.sol``.
        test_source: Complete Solidity Foundry test source code.
        fork: Name of a running local Anvil fork started by ``evm_fork``
            (default ``"default"``).
        match_test: Optional Foundry ``--match-test`` regex filter to run a
            specific test function.
    """
    session = _get_sandbox_session(ctx)
    if session is None:
        return _error_json("No sandbox_session available in tool context")

    source_err = (
        "Invalid test_source: Solidity test source must be non-empty"
        if not test_source.strip()
        else None
    )
    if err := _first_error(
        _validate_poc_name(name),
        source_err,
        _validate_fork_name(fork, field="fork"),
    ):
        return _error_json(err)

    payload: dict[str, Any] = {
        "fork": fork,
        "name": name,
        "test_source": test_source,
        "verbosity": 3,
    }
    if match_test.strip():
        payload["match_test"] = match_test.strip()

    raw, _ = await _run_helper(session, "forge_poc", payload, timeout=600.0)
    return raw
