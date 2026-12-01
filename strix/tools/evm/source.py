"""Verified-contract source fetching (Sourcify v2, Etherscan v2 fallback) and staging."""

from __future__ import annotations

import io
import json
import os
import re
from pathlib import Path, PurePosixPath
from typing import Any, Protocol, cast
from urllib.parse import quote

import httpx


SOURCIFY_V2_BASE_URL = "https://sourcify.dev/server/v2/contract"
SOURCIFY_FIELDS = "abi,sources,compilation,proxyResolution"
ETHERSCAN_V2_API_URL = "https://api.etherscan.io/v2/api"
WORKSPACE_SOURCES_ROOT = Path("/workspace/evm/sources")
DEFAULT_TIMEOUT_SECONDS = 30.0

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_APIKEY_PARAM_RE = re.compile(r"(?i)(apikey=)[^&\s'\"<>]+")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_PRIVILEGED_RE = re.compile(
    r"only[A-Z]\w*|onlyRole|requiresAuth|\bauth\b|_checkOwner|_checkRole|msg\.sender\s*=="
)
_SOL_FUNCTION_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_INTERNAL_VISIBILITY_RE = re.compile(r"\b(?:internal|private)\b")
_SOL_TOKEN_RE = re.compile(
    r'"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\])*'"
    r"|//[^\n]*"
    r"|/\*[\s\S]*?\*/"
)
_NON_NEWLINE_RE = re.compile(r"[^\n]")
_READONLY_MUTABILITIES = frozenset({"view", "pure"})


class SourceFetchError(RuntimeError):
    """Raised when verified contract source cannot be fetched."""


class SandboxWriter(Protocol):
    """Minimal sandbox session interface required for staging source files."""

    async def write(self, path: Path, data: io.IOBase) -> Any:
        """Write a file into the sandbox workspace."""
        ...


def _validate_inputs(address: str, chain_id: int) -> None:
    if not _ADDRESS_RE.match(address):
        raise ValueError(f"Invalid EVM address: {address!r}")
    if isinstance(chain_id, bool) or chain_id <= 0:
        raise ValueError(f"Invalid chain_id: {chain_id!r}")


def _redact_secret(text: str, secret: str) -> str:
    redacted = _APIKEY_PARAM_RE.sub(r"\1<redacted>", text)
    if secret:
        redacted = redacted.replace(secret, "<redacted>")
        encoded = quote(secret, safe="")
        if encoded:
            redacted = redacted.replace(encoded, "<redacted>")
    return redacted


def _validate_source_path(raw_path: str) -> PurePosixPath:
    """Validate a relative contract source path against traversal or absolute writes."""
    if not raw_path or not raw_path.strip():
        raise ValueError("Rejected empty source path")
    if "\x00" in raw_path or "\\" in raw_path:
        raise ValueError(f"Rejected unsafe source path: {raw_path!r}")
    if raw_path.startswith(("/", "~")) or _WINDOWS_DRIVE_RE.match(raw_path):
        raise ValueError(f"Rejected absolute source path: {raw_path!r}")
    raw_segments = raw_path.split("/")
    if ".." in raw_segments:
        raise ValueError(f"Rejected path-traversal source path: {raw_path!r}")
    rel = PurePosixPath(raw_path)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts or rel.parts == (".",):
        raise ValueError(f"Rejected unsafe source path: {raw_path!r}")
    return rel


def _as_str_dict(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    mapping = cast("dict[object, object]", value)
    return {str(k): v for k, v in mapping.items()}


def _as_dict_list(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    items = cast("list[object]", value)
    return [_as_str_dict(cast("object", item)) for item in items if isinstance(item, dict)]


def _as_str_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    items = cast("list[object]", value)
    return [item for item in items if isinstance(item, str)]


def _extract_source_map(raw_sources: object) -> dict[str, str]:
    sources_dict = _as_str_dict(raw_sources)
    result: dict[str, str] = {}
    for path, entry in sources_dict.items():
        if isinstance(entry, dict):
            entry_dict = _as_str_dict(cast("object", entry))
            content = entry_dict.get("content")
            if isinstance(content, str):
                result[path] = content
        elif isinstance(entry, str):
            result[path] = entry
    return result


def _parse_sourcify_response(
    address: str,
    chain_id: int,
    payload: dict[str, Any],
) -> dict[str, Any]:
    compilation = _as_str_dict(payload.get("compilation"))
    compiler_settings = _as_str_dict(compilation.get("compilerSettings"))
    proxy_raw = _as_str_dict(payload.get("proxyResolution"))

    name = str(compilation.get("name") or "")
    if not name:
        fqn = str(compilation.get("fullyQualifiedName") or "")
        if ":" in fqn:
            name = fqn.rsplit(":", 1)[-1]

    implementations: list[dict[str, str]] = []
    for impl in _as_dict_list(proxy_raw.get("implementations")):
        impl_addr = str(impl.get("address") or "").strip()
        if impl_addr:
            implementations.append(
                {
                    "address": impl_addr,
                    "name": str(impl.get("name") or ""),
                }
            )

    return {
        "source": "sourcify",
        "address": str(payload.get("address") or address),
        "chain_id": chain_id,
        "name": name,
        "compiler_version": str(compilation.get("compilerVersion") or ""),
        "abi": _as_dict_list(payload.get("abi")),
        "sources": _extract_source_map(payload.get("sources")),
        "proxy": {
            "is_proxy": bool(proxy_raw.get("isProxy", False)),
            "implementations": implementations,
        },
        "remappings": _as_str_list(compiler_settings.get("remappings")),
    }


def _parse_etherscan_sources(
    raw_source: str,
    contract_name: str,
) -> tuple[dict[str, str], list[str]]:
    stripped = raw_source.strip()
    if stripped.startswith("{{") and stripped.endswith("}}"):
        try:
            standard_json: object = json.loads(stripped[1:-1])
        except json.JSONDecodeError as exc:
            raise SourceFetchError("Etherscan returned malformed standard-json SourceCode") from exc
        if isinstance(standard_json, dict):
            parsed_dict = _as_str_dict(cast("object", standard_json))
            settings = _as_str_dict(parsed_dict.get("settings"))
            return (
                _extract_source_map(parsed_dict.get("sources")),
                _as_str_list(settings.get("remappings")),
            )

    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj: object = json.loads(stripped)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            parsed_obj = _as_str_dict(cast("object", obj))
            nested_sources = parsed_obj.get("sources")
            if isinstance(nested_sources, dict):
                nested_dict = _as_str_dict(cast("object", nested_sources))
                if not isinstance(nested_dict.get("content"), str):
                    settings = _as_str_dict(parsed_obj.get("settings"))
                    return (
                        _extract_source_map(nested_dict),
                        _as_str_list(settings.get("remappings")),
                    )
            extracted = _extract_source_map(parsed_obj)
            if extracted:
                return extracted, []

    filename = f"{contract_name}.sol" if contract_name else "Contract.sol"
    return {filename: raw_source}, []


def _parse_etherscan_abi(raw_abi: object) -> list[dict[str, Any]]:
    if isinstance(raw_abi, list):
        return _as_dict_list(cast("object", raw_abi))
    if isinstance(raw_abi, str) and raw_abi.strip().startswith("["):
        try:
            parsed: object = json.loads(raw_abi)
        except json.JSONDecodeError:
            return []
        return _as_dict_list(parsed)
    return []


def _parse_etherscan_response(
    address: str,
    chain_id: int,
    payload: dict[str, Any],
    api_key: str,
) -> dict[str, Any]:
    status = str(payload.get("status") or "")
    raw_result: object = payload.get("result")
    result_items = _as_dict_list(raw_result)
    if status != "1" or not result_items:
        raw_detail: object = raw_result or payload.get("message") or "unknown error"
        detail = _redact_secret(str(raw_detail), api_key)
        raise SourceFetchError(f"Etherscan v2 failed for {address} on chain {chain_id}: {detail}")

    entry = result_items[0]
    raw_source = entry.get("SourceCode")
    if not isinstance(raw_source, str) or not raw_source.strip():
        raise SourceFetchError(
            f"Contract {address} on chain {chain_id} is not verified on Sourcify or Etherscan."
        )

    contract_name = str(entry.get("ContractName") or "").strip()
    sources, remappings = _parse_etherscan_sources(raw_source, contract_name)
    if not sources:
        raise SourceFetchError(
            f"Etherscan v2 returned no source files for {address} on chain {chain_id}."
        )

    impl_addr = str(entry.get("Implementation") or "").strip()
    is_proxy = str(entry.get("Proxy") or "").strip() == "1" or bool(impl_addr)
    implementations = [{"address": impl_addr, "name": ""}] if impl_addr else []

    return {
        "source": "etherscan",
        "address": address,
        "chain_id": chain_id,
        "name": contract_name,
        "compiler_version": str(entry.get("CompilerVersion") or ""),
        "abi": _parse_etherscan_abi(entry.get("ABI")),
        "sources": sources,
        "proxy": {
            "is_proxy": is_proxy,
            "implementations": implementations,
        },
        "remappings": remappings,
    }


async def _fetch_from_sourcify(
    http: httpx.AsyncClient,
    address: str,
    chain_id: int,
) -> dict[str, Any] | None:
    url = f"{SOURCIFY_V2_BASE_URL}/{chain_id}/{address}?fields={SOURCIFY_FIELDS}"
    try:
        resp = await http.get(url)
    except httpx.HTTPError as exc:
        raise SourceFetchError(f"Sourcify v2 request failed: {exc}") from exc

    if resp.status_code == 404:
        return None
    if resp.status_code != 200:
        raise SourceFetchError(
            f"Sourcify v2 returned HTTP {resp.status_code} for {address} on chain {chain_id}"
        )
    try:
        raw_payload: object = resp.json()
    except json.JSONDecodeError as exc:
        raise SourceFetchError("Sourcify v2 returned invalid JSON") from exc
    if not isinstance(raw_payload, dict):
        raise SourceFetchError("Sourcify v2 returned unexpected JSON payload")
    return _parse_sourcify_response(
        address,
        chain_id,
        _as_str_dict(cast("object", raw_payload)),
    )


async def _fetch_from_etherscan(
    http: httpx.AsyncClient,
    address: str,
    chain_id: int,
    api_key: str,
) -> dict[str, Any]:
    params = {
        "chainid": str(chain_id),
        "module": "contract",
        "action": "getsourcecode",
        "address": address,
        "apikey": api_key,
    }
    try:
        resp = await http.get(ETHERSCAN_V2_API_URL, params=params)
    except httpx.HTTPError as exc:
        safe_msg = _redact_secret(str(exc), api_key)
        raise SourceFetchError(f"Etherscan v2 request failed: {safe_msg}") from None

    if resp.status_code != 200:
        raise SourceFetchError(
            f"Etherscan v2 returned HTTP {resp.status_code} for {address} on chain {chain_id}"
        )
    try:
        raw_payload: object = resp.json()
    except json.JSONDecodeError:
        raise SourceFetchError("Etherscan v2 returned invalid JSON") from None
    if not isinstance(raw_payload, dict):
        raise SourceFetchError("Etherscan v2 returned unexpected JSON payload")
    return _parse_etherscan_response(
        address,
        chain_id,
        _as_str_dict(cast("object", raw_payload)),
        api_key,
    )


async def fetch_source(
    address: str,
    chain_id: int,
    *,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Fetch verified contract source from Sourcify v2, falling back to Etherscan v2.

    Args:
        address: Checksummed or lowercase 20-byte EVM contract address (0x-prefixed).
        chain_id: Positive integer EVM chain ID (e.g. 1 for Ethereum, 8453 for Base).
        client: Optional httpx.AsyncClient (primarily for testing with MockTransport).

    Returns:
        Normalized contract source bundle dict. Never contains the Etherscan API key.
    """
    _validate_inputs(address, chain_id)

    async def _run(http: httpx.AsyncClient) -> dict[str, Any]:
        sourcify_result = await _fetch_from_sourcify(http, address, chain_id)
        if sourcify_result is not None:
            return sourcify_result

        api_key = os.environ.get("ETHERSCAN_API_KEY", "").strip()
        if not api_key:
            raise SourceFetchError(
                f"Contract {address} on chain {chain_id} is not verified on Sourcify; "
                "set ETHERSCAN_API_KEY to query Etherscan v2."
            )
        return await _fetch_from_etherscan(http, address, chain_id, api_key)

    if client is not None:
        return await _run(client)
    async with httpx.AsyncClient(timeout=DEFAULT_TIMEOUT_SECONDS) as managed_client:
        return await _run(managed_client)


def _extract_abi_functions(abi: list[dict[str, Any]]) -> list[dict[str, Any]]:
    functions: list[dict[str, Any]] = []
    for item in abi:
        if item.get("type") != "function":
            continue
        mutability = str(item.get("stateMutability") or "")
        if not mutability:
            if item.get("payable"):
                mutability = "payable"
            elif item.get("constant"):
                mutability = "view"
            else:
                mutability = "nonpayable"
        inputs = [
            {
                "name": str(inp.get("name") or ""),
                "type": str(inp.get("type") or ""),
            }
            for inp in _as_dict_list(item.get("inputs"))
        ]
        functions.append(
            {
                "name": str(item.get("name") or ""),
                "inputs": inputs,
                "stateMutability": mutability,
            }
        )

    functions.sort(key=lambda fn: 1 if fn["stateMutability"] in _READONLY_MUTABILITIES else 0)
    return functions


def _strip_comments_and_strings(source: str) -> str:
    """Replace comments and string interiors with spaces while preserving line numbers."""

    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        if token[0] in {'"', "'"}:
            return token[0] + _NON_NEWLINE_RE.sub(" ", token[1:-1]) + token[-1]
        return _NON_NEWLINE_RE.sub(" ", token)

    return _SOL_TOKEN_RE.sub(_replace, source)


def _extract_function_header_and_body(cleaned: str, start_after_paren: int) -> tuple[str, str]:
    """Extract a Solidity function's header (after '(') and optional '{...}' body."""
    length = len(cleaned)
    paren_depth = 1
    idx = start_after_paren
    while idx < length and paren_depth > 0:
        ch = cleaned[idx]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
        idx += 1

    header_end = idx
    while header_end < length and cleaned[header_end] not in "{;":
        header_end += 1

    header = cleaned[start_after_paren:header_end]
    if header_end >= length or cleaned[header_end] != "{":
        return header, ""

    brace_depth = 1
    body_end = header_end + 1
    while body_end < length and brace_depth > 0:
        ch = cleaned[body_end]
        if ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
        body_end += 1
    return header, cleaned[header_end:body_end]


def _find_privileged_candidates(
    sources: dict[str, str],
    abi_functions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    for source_path in sorted(sources):
        cleaned = _strip_comments_and_strings(sources[source_path])
        for match in _SOL_FUNCTION_RE.finditer(cleaned):
            fn_name = match.group(1)
            header, body = _extract_function_header_and_body(cleaned, match.end())
            if _INTERNAL_VISIBILITY_RE.search(header):
                continue
            hits = list(
                dict.fromkeys(
                    _PRIVILEGED_RE.findall(fn_name)
                    + _PRIVILEGED_RE.findall(header)
                    + _PRIVILEGED_RE.findall(body)
                )
            )
            if not hits:
                continue
            line_no = cleaned.count("\n", 0, match.start()) + 1
            seen_names.add(fn_name)
            candidates.append(
                {
                    "name": fn_name,
                    "file": source_path,
                    "line": line_no,
                    "matches": hits,
                }
            )

    for fn in abi_functions:
        fn_name = str(fn.get("name") or "")
        if not fn_name or fn_name in seen_names:
            continue
        hits = list(dict.fromkeys(_PRIVILEGED_RE.findall(fn_name)))
        if hits:
            seen_names.add(fn_name)
            candidates.append(
                {
                    "name": fn_name,
                    "file": "abi.json",
                    "line": 0,
                    "matches": hits,
                }
            )

    return candidates


async def fetch_and_stage_source(
    session: SandboxWriter,
    address: str,
    chain_id: int,
    *,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Fetch verified contract source and stage files into the sandbox workspace.

    Writes every validated source file plus ``abi.json`` and ``metadata.json`` under
    ``/workspace/evm/sources/<chain_id>/<address lower>/``. Rejects any source path
    that is absolute or contains path traversal segments before performing any write.

    Args:
        session: Sandbox session providing ``async write(path, data)``.
        address: EVM contract address (0x-prefixed 40 hex chars).
        chain_id: Positive integer EVM chain ID.
        client: Optional httpx.AsyncClient (primarily for testing).

    Returns:
        Summary dict containing staged directory, contract metadata, ordered ABI
        functions (state-changing first), proxy info, and privileged candidates.
    """
    fetched = await fetch_source(address, chain_id, client=client)
    sources = _as_str_dict(fetched.get("sources"))

    validated_files: list[tuple[PurePosixPath, str]] = []
    for raw_path, content in sources.items():
        if not isinstance(content, str):
            continue
        rel_path = _validate_source_path(raw_path)
        validated_files.append((rel_path, content))

    base_dir = WORKSPACE_SOURCES_ROOT / str(chain_id) / address.lower()

    for rel_path, content in validated_files:
        target_path = base_dir / rel_path
        await session.write(target_path, io.BytesIO(content.encode("utf-8")))

    abi = _as_dict_list(fetched.get("abi"))
    await session.write(
        base_dir / "abi.json",
        io.BytesIO(json.dumps(abi, indent=2).encode("utf-8")),
    )

    metadata = {
        "source": fetched["source"],
        "address": fetched["address"],
        "chain_id": fetched["chain_id"],
        "name": fetched["name"],
        "compiler_version": fetched["compiler_version"],
        "proxy": fetched["proxy"],
        "remappings": fetched["remappings"],
        "files": sorted(str(rel) for rel, _ in validated_files),
    }
    await session.write(
        base_dir / "metadata.json",
        io.BytesIO(json.dumps(metadata, indent=2).encode("utf-8")),
    )

    abi_functions = _extract_abi_functions(abi)
    staged_sources = {str(rel): content for rel, content in validated_files}
    privileged_candidates = _find_privileged_candidates(staged_sources, abi_functions)

    return {
        "dir": str(base_dir),
        "source": fetched["source"],
        "name": fetched["name"],
        "compiler_version": fetched["compiler_version"],
        "file_count": len(validated_files),
        "abi_functions": abi_functions,
        "proxy": fetched["proxy"],
        "privileged_candidates": privileged_candidates,
    }
