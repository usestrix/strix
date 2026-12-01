"""Tests for verified-contract source fetching and staging (strix.tools.evm.source)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import httpx
import pytest

from strix.tools.evm.source import (
    SourceFetchError,
    fetch_and_stage_source,
    fetch_source,
)


if TYPE_CHECKING:
    import io
    from pathlib import Path


USDC_BASE_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
USDC_BASE_CHAIN_ID = 8453

# Trimmed fixture matching real Sourcify v2 response shape for Base USDC proxy
# (GET /server/v2/contract/8453/0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
#  ?fields=abi,sources,compilation,proxyResolution).
SOURCIFY_TRIMMED_FIXTURE: dict[str, Any] = {
    "match": "exact_match",
    "chainId": "8453",
    "address": USDC_BASE_ADDRESS,
    "abi": [
        {
            "type": "constructor",
            "inputs": [{"name": "implementationContract", "type": "address"}],
            "stateMutability": "nonpayable",
        },
        {
            "type": "event",
            "name": "AdminChanged",
            "inputs": [
                {"name": "previousAdmin", "type": "address", "indexed": False},
                {"name": "newAdmin", "type": "address", "indexed": False},
            ],
            "anonymous": False,
        },
        {
            "type": "function",
            "name": "admin",
            "inputs": [],
            "outputs": [{"name": "", "type": "address"}],
            "stateMutability": "view",
        },
        {
            "type": "function",
            "name": "upgradeTo",
            "inputs": [{"name": "newImplementation", "type": "address"}],
            "outputs": [],
            "stateMutability": "nonpayable",
        },
        {
            "type": "function",
            "name": "implementation",
            "inputs": [],
            "outputs": [{"name": "", "type": "address"}],
            "stateMutability": "view",
        },
        {
            "type": "function",
            "name": "changeAdmin",
            "inputs": [{"name": "newAdmin", "type": "address"}],
            "outputs": [],
            "stateMutability": "payable",
        },
    ],
    "sources": {
        "contracts/v1/FiatTokenProxy.sol": {
            "content": (
                "pragma solidity 0.6.12;\n"
                "contract FiatTokenProxy {\n"
                "    address private _admin;\n"
                "    modifier ifAdmin() { require(msg.sender == _admin); _; }\n"
                "    function admin() external view returns (address) { return _admin; }\n"
                "    function upgradeTo(address impl) external onlyOwner { _upgrade(impl); }\n"
                "    function changeAdmin(address next) external payable {\n"
                "        require(msg.sender == _admin, 'denied');\n"
                "        _admin = next;\n"
                "    }\n"
                "}\n"
            ),
        },
        "@openzeppelin/contracts/utils/Address.sol": {
            "content": "pragma solidity 0.6.12;\nlibrary Address {}\n",
        },
    },
    "compilation": {
        "language": "Solidity",
        "compiler": "solc",
        "compilerVersion": "0.6.12+commit.27d51765",
        "compilerSettings": {
            "optimizer": {"enabled": True, "runs": 10000000},
            "remappings": ["@openzeppelin/=lib/openzeppelin-contracts/"],
        },
        "name": "FiatTokenProxy",
        "fullyQualifiedName": "contracts/v1/FiatTokenProxy.sol:FiatTokenProxy",
    },
    "proxyResolution": {
        "isProxy": True,
        "proxyType": "ZeppelinOSProxy",
        "implementations": [
            {
                "address": "0x2Ce6311ddAE708829bc0784C967b7d77D19FD779",
                "name": "FiatTokenV2_2",
            }
        ],
    },
}


class FakeSandboxSession:
    """In-memory sandbox writer recording all staged files."""

    def __init__(self) -> None:
        self.writes: dict[str, bytes] = {}

    async def write(self, path: Path, data: io.IOBase) -> None:
        payload = data.read()
        assert isinstance(payload, bytes)
        self.writes[str(path)] = payload


def _etherscan_payload(
    source_code: str,
    *,
    contract_name: str = "Vault",
    compiler_version: str = "v0.8.24+commit.e11b9ed9",
    abi: list[dict[str, Any]] | None = None,
    proxy: str = "0",
    implementation: str = "",
) -> dict[str, Any]:
    return {
        "status": "1",
        "message": "OK",
        "result": [
            {
                "SourceCode": source_code,
                "ABI": json.dumps(abi or []),
                "ContractName": contract_name,
                "CompilerVersion": compiler_version,
                "Proxy": proxy,
                "Implementation": implementation,
            }
        ],
    }


async def test_sourcify_hit() -> None:
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        assert request.url.host == "sourcify.dev"
        assert request.url.path == f"/server/v2/contract/{USDC_BASE_CHAIN_ID}/{USDC_BASE_ADDRESS}"
        assert request.url.params["fields"] == "abi,sources,compilation,proxyResolution"
        return httpx.Response(200, json=SOURCIFY_TRIMMED_FIXTURE)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await fetch_source(USDC_BASE_ADDRESS, USDC_BASE_CHAIN_ID, client=client)

    assert len(seen_urls) == 1
    assert result["source"] == "sourcify"
    assert result["address"] == USDC_BASE_ADDRESS
    assert result["chain_id"] == USDC_BASE_CHAIN_ID
    assert result["name"] == "FiatTokenProxy"
    assert result["compiler_version"] == "0.6.12+commit.27d51765"
    assert result["remappings"] == ["@openzeppelin/=lib/openzeppelin-contracts/"]
    assert result["proxy"] == {
        "is_proxy": True,
        "implementations": [
            {
                "address": "0x2Ce6311ddAE708829bc0784C967b7d77D19FD779",
                "name": "FiatTokenV2_2",
            }
        ],
    }
    assert set(result["sources"]) == {
        "contracts/v1/FiatTokenProxy.sol",
        "@openzeppelin/contracts/utils/Address.sol",
    }
    assert len(result["abi"]) == 6


@pytest.mark.parametrize(
    ("shape", "source_code", "expected_files", "expected_remappings"),
    [
        (
            "plain",
            "pragma solidity ^0.8.24;\ncontract Vault { function sweep() external onlyOwner {} }\n",
            {"Vault.sol"},
            [],
        ),
        (
            "standard_json_double_braces",
            "{"
            + json.dumps(
                {
                    "language": "Solidity",
                    "sources": {
                        "src/Vault.sol": {"content": "contract Vault {}"},
                        "src/Access.sol": {"content": "contract Access {}"},
                    },
                    "settings": {"remappings": ["@oz/=lib/oz/"]},
                }
            )
            + "}",
            {"src/Vault.sol", "src/Access.sol"},
            ["@oz/=lib/oz/"],
        ),
        (
            "single_json_map",
            json.dumps(
                {
                    "contracts/Vault.sol": {"content": "contract Vault {}"},
                    "contracts/IVault.sol": {"content": "interface IVault {}"},
                }
            ),
            {"contracts/Vault.sol", "contracts/IVault.sol"},
            [],
        ),
    ],
)
async def test_sourcify_404_falls_back_to_etherscan_all_shapes(
    monkeypatch: pytest.MonkeyPatch,
    shape: str,
    source_code: str,
    expected_files: set[str],
    expected_remappings: list[str],
) -> None:
    key_fixture = "ETHERSCAN_TEST_VAL_998877"
    monkeypatch.setenv("ETHERSCAN_API_KEY", key_fixture)

    impl_addr = "0x1111111111111111111111111111111111111111"
    abi: list[dict[str, Any]] = [
        {"type": "function", "name": "sweep", "inputs": [], "stateMutability": "nonpayable"}
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "sourcify.dev":
            return httpx.Response(404, json={"message": "Contract not found"})
        assert request.url.host == "api.etherscan.io"
        assert request.url.path == "/v2/api"
        assert request.url.params["chainid"] == "1"
        assert request.url.params["module"] == "contract"
        assert request.url.params["action"] == "getsourcecode"
        assert request.url.params["address"] == USDC_BASE_ADDRESS
        assert request.url.params["apikey"] == key_fixture
        return httpx.Response(
            200,
            json=_etherscan_payload(
                source_code,
                abi=abi,
                proxy="1",
                implementation=impl_addr,
            ),
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await fetch_source(USDC_BASE_ADDRESS, 1, client=client)

    assert shape
    assert result["source"] == "etherscan"
    assert result["name"] == "Vault"
    assert result["compiler_version"] == "v0.8.24+commit.e11b9ed9"
    assert set(result["sources"]) == expected_files
    assert result["remappings"] == expected_remappings
    assert result["proxy"] == {
        "is_proxy": True,
        "implementations": [{"address": impl_addr, "name": ""}],
    }
    assert key_fixture not in json.dumps(result)


async def test_sourcify_404_without_etherscan_key_gives_clear_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ETHERSCAN_API_KEY", raising=False)
    called_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        called_hosts.append(request.url.host)
        return httpx.Response(404, json={"message": "not found"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SourceFetchError) as exc_info:
            await fetch_source(USDC_BASE_ADDRESS, 8453, client=client)

    assert called_hosts == ["sourcify.dev"]
    assert "not verified on Sourcify; set ETHERSCAN_API_KEY" in str(exc_info.value)


@pytest.mark.parametrize("failure_mode", ["http_500", "network_error", "api_error_echo"])
async def test_api_key_never_leaks_in_errors_or_staged_output(
    monkeypatch: pytest.MonkeyPatch,
    failure_mode: str,
) -> None:
    key_fixture = "SUPER_PRIVATE_ETHERSCAN_KEY_XYZ123"
    monkeypatch.setenv("ETHERSCAN_API_KEY", key_fixture)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "sourcify.dev":
            return httpx.Response(404)
        if failure_mode == "http_500":
            return httpx.Response(500, text=f"upstream error for {key_fixture}")
        if failure_mode == "network_error":
            raise httpx.ConnectError(
                f"Connection failed for {request.url}",
                request=request,
            )
        return httpx.Response(
            200,
            json={
                "status": "0",
                "message": "NOTOK",
                "result": f"Invalid API Key {key_fixture} at apikey={key_fixture}",
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SourceFetchError) as exc_info:
            await fetch_source(USDC_BASE_ADDRESS, 1, client=client)

    err_msg = str(exc_info.value)
    assert key_fixture not in err_msg
    assert exc_info.value.__cause__ is None


@pytest.mark.parametrize(
    "bad_path",
    [
        "../../etc/passwd",
        "contracts/../../../etc/shadow",
        "/etc/passwd",
        "/Users/lnguyen/circle/FiatTokenProxy.sol",
        "contracts\\..\\evil.sol",
        "C:evil.sol",
        "~root/evil.sol",
        "",
    ],
)
async def test_path_traversal_and_absolute_source_paths_rejected(bad_path: str) -> None:
    payload = {
        **SOURCIFY_TRIMMED_FIXTURE,
        "sources": {
            "contracts/Good.sol": {"content": "contract Good {}"},
            bad_path: {"content": "contract Evil {}"},
        },
    }

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    session = FakeSandboxSession()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ValueError, match="Rejected"):
            await fetch_and_stage_source(
                session,
                USDC_BASE_ADDRESS,
                USDC_BASE_CHAIN_ID,
                client=client,
            )

    assert session.writes == {}


async def test_fetch_and_stage_writes_expected_workspace_paths_and_sorts_abi() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=SOURCIFY_TRIMMED_FIXTURE)

    session = FakeSandboxSession()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        staged = await fetch_and_stage_source(
            session,
            USDC_BASE_ADDRESS,
            USDC_BASE_CHAIN_ID,
            client=client,
        )

    expected_dir = f"/workspace/evm/sources/{USDC_BASE_CHAIN_ID}/{USDC_BASE_ADDRESS.lower()}"
    assert staged["dir"] == expected_dir
    assert staged["name"] == "FiatTokenProxy"
    assert staged["compiler_version"] == "0.6.12+commit.27d51765"
    assert staged["file_count"] == 2
    assert staged["proxy"]["is_proxy"] is True

    expected_written_paths = {
        f"{expected_dir}/contracts/v1/FiatTokenProxy.sol",
        f"{expected_dir}/@openzeppelin/contracts/utils/Address.sol",
        f"{expected_dir}/abi.json",
        f"{expected_dir}/metadata.json",
    }
    assert set(session.writes) == expected_written_paths

    staged_abi = json.loads(session.writes[f"{expected_dir}/abi.json"].decode("utf-8"))
    assert len(staged_abi) == 6
    staged_meta = json.loads(session.writes[f"{expected_dir}/metadata.json"].decode("utf-8"))
    assert staged_meta["source"] == "sourcify"
    assert staged_meta["chain_id"] == USDC_BASE_CHAIN_ID
    assert staged_meta["files"] == [
        "@openzeppelin/contracts/utils/Address.sol",
        "contracts/v1/FiatTokenProxy.sol",
    ]

    # State-changing functions (nonpayable/payable) come before read-only (view/pure).
    abi_names = [fn["name"] for fn in staged["abi_functions"]]
    assert abi_names == ["upgradeTo", "changeAdmin", "admin", "implementation"]


async def test_privileged_candidates_detection() -> None:
    source = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract Treasury {
    address public owner;
    address public guardian;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function _checkOwner() internal view {
        require(msg.sender == owner, "not owner");
    }

    // Comment mentioning onlyOwner and msg.sender == should not trigger publicView
    function publicView() external view returns (address) {
        return owner;
    }

    function pause() external onlyOwner {
        // paused
    }

    function mint(
        address to,
        uint256 amount
    ) external onlyRole(MINTER_ROLE) {
        // mint
    }

    function emergencyWithdraw(address to) external {
        require(msg.sender == guardian, "not guardian");
    }

    function upgrade(address impl) external {
        _checkOwner();
    }

    function rely(address usr) external auth {
        // grant
    }

    function setFee(uint256 bps) external requiresAuth {
        // fee
    }
}
"""
    fixture: dict[str, Any] = {
        **SOURCIFY_TRIMMED_FIXTURE,
        "abi": [],
        "sources": {"src/Treasury.sol": {"content": source}},
    }

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=fixture)

    session = FakeSandboxSession()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        staged = await fetch_and_stage_source(
            session,
            USDC_BASE_ADDRESS,
            1,
            client=client,
        )

    by_name = {entry["name"]: entry for entry in staged["privileged_candidates"]}
    assert set(by_name) == {
        "pause",
        "mint",
        "emergencyWithdraw",
        "upgrade",
        "rely",
        "setFee",
    }
    assert "onlyOwner" in by_name["pause"]["matches"]
    assert "onlyRole" in by_name["mint"]["matches"]
    assert any(m.startswith("msg.sender") for m in by_name["emergencyWithdraw"]["matches"])
    assert "_checkOwner" in by_name["upgrade"]["matches"]
    assert "auth" in by_name["rely"]["matches"]
    assert "requiresAuth" in by_name["setFee"]["matches"]
    assert all(
        entry["file"] == "src/Treasury.sol" and entry["line"] > 0 for entry in by_name.values()
    )


@pytest.mark.parametrize(
    ("address", "chain_id"),
    [
        ("not-an-address", 1),
        ("0x1234", 1),
        (USDC_BASE_ADDRESS, 0),
        (USDC_BASE_ADDRESS, -5),
    ],
)
async def test_invalid_inputs_raise_value_error(address: str, chain_id: int) -> None:
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(500))
    ) as client:
        with pytest.raises(ValueError, match="Invalid"):
            await fetch_source(address, chain_id, client=client)
