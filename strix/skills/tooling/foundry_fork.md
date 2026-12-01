---
name: foundry-fork
description: Fork-only EVM toolkit for hybrid targets - the Strix evm_* tools first (fork, privileges, simulate with balance diff), raw anvil/cast/forge/slither as fallback, with the sandbox's no-broadcast guard
---

# Foundry Fork Toolkit

The sandbox ships Foundry (`anvil`, `cast`, `forge`) and `slither` for contract work on hybrid web2/web3 targets. Everything that changes chain state runs on a **local anvil fork pinned to a block**. Public RPC URLs are only read-only inputs.

## Safety — Read First

- `cast` and `forge` are wrapped by `strix-evm-guard` (real binaries in `/opt/foundry/bin`). It refuses, unless an explicit `--rpc-url`/`--fork-url`/`-r` (forge also `-f`) is given and every one points at a loopback host (`localhost`, `127.0.0.0/8`, `::1`) or a host listed in `STRIX_EVM_FORK_HOSTS`:
  - `cast send|s`, `cast batch-send|bs`, `cast publish|p`
  - `cast rpc <method containing "send">` (e.g. `eth_sendRawTransaction`)
  - any other cast subcommand given a signer flag (`--private-key`, `--mnemonic`, `--keystore`, `--account`, `--ledger`, `--trezor`, `--aws`, `--gcp`, `--turnkey`, `--browser`, `--interactive`, `--unlocked`); offline `cast wallet`, `cast mktx`, `cast batch-mktx` are allowed
  - `forge script` / `forge create` with `--broadcast` or `--resume`
- Always refused: `--flashbots`, `forge verify-contract`, any `--verify`.
- `ETH_RPC_URL` and `foundry.toml` endpoints are not trusted for broadcasting — pass `--rpc-url http://127.0.0.1:8545` explicitly.
- The guard is defence in depth, not a boundary. Regardless of it: never broadcast to a public chain, never use real or funded private keys (only anvil's public default test accounts or impersonation), never send transactions to a public RPC from Python/JS.

## Use the Strix EVM Tools First

The structured `evm_*` tools are the default for every task they cover. They run the same binaries in this sandbox, return JSON, keep fork state shared between agents, and write privilege edges and evidence into the run's web3 asset map and reports, which hand-written `cast` output does not. Use raw `cast`/`forge` (sections below) only for something no tool covers, and say which gap you are filling.

| Task | Tool |
|---|---|
| Start, share, reset, stop a pinned fork | `evm_fork` |
| Code, proxy slots, owner/admin, Safe owners/modules, role and timelock members of a contract | `evm_inspect_contract` |
| Allowances held and granted (ERC-20/721, Permit2), roles, ownerships, proxy-admin and Safe rights of an address | `evm_address_privileges` |
| Typed reads; calldata, transaction and log decoding | `evm_call`, `evm_decode` |
| Verified source and ABI | `evm_fetch_source` |
| Impact proof: impersonated transaction with before/after balance diff | `evm_simulate` |
| Static triage of staged source; multi-step Foundry PoC on the fork | `evm_slither`, `evm_forge_poc` |

Required on hybrid targets:

- Run `evm_address_privileges` for every wallet, signer, relayer or session-key address you record with `record_web3_asset`. This produces the privilege edges the coordinator branches on.
- Prove on-chain impact with `evm_simulate` (or `evm_forge_poc` for multi-step chains) and cite its balance diff in the report. A `cast send --unlocked` sequence is a fallback, not the evidence of record.

# Raw Foundry (fallback when no evm_* tool covers the step)

## Start a Pinned Fork

```bash
# READ_RPC: an RPC URL from the engagement/operator (read-only use). Pin the block for reproducibility.
anvil --fork-url "$READ_RPC" --fork-block-number 21000000 --chain-id 8453 \
      --host 127.0.0.1 --port 8545 --silent > /tmp/anvil.log 2>&1 &
export FORK=http://127.0.0.1:8545
cast block-number --rpc-url $FORK
```

Without a read RPC, `anvil` alone gives an empty local chain for deploying test contracts.

## Read Deployed Contracts

```bash
cast code $ADDR --rpc-url $FORK | wc -c                       # deployed?
cast storage $ADDR 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url $FORK  # EIP-1967 impl
cast storage $ADDR 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103 --rpc-url $FORK  # EIP-1967 admin
cast call $TOKEN "decimals()(uint8)" --rpc-url $FORK
cast call $TOKEN "balanceOf(address)(uint256)" $USER --rpc-url $FORK
cast call $TOKEN "allowance(address,address)(uint256)" $OWNER $SPENDER --rpc-url $FORK
cast call $ACCOUNT "owner()(address)" --rpc-url $FORK
cast logs --from-block 20999000 --to-block 21000000 --address $TOKEN \
  "Transfer(address indexed,address indexed,uint256)" --rpc-url $FORK
cast receipt $TXHASH --rpc-url $FORK
cast run $TXHASH --rpc-url $FORK            # replay a mined tx with trace
```

Decoding:

```bash
cast 4byte 0xa9059cbb
cast 4byte-decode 0xa9059cbb000000...
cast calldata-decode "execute(address,uint256,bytes)" 0x...
cast abi-decode "balanceOf(address)(uint256)" 0x...
cast sig "transfer(address,uint256)"
```

## Change State on the Fork

```bash
cast rpc evm_snapshot --rpc-url $FORK                          # returns id; revert with evm_revert <id>
cast rpc anvil_impersonateAccount $WHALE --rpc-url $FORK
cast rpc anvil_setBalance $WHALE 0x56BC75E2D63100000 --rpc-url $FORK   # 100 ETH for gas
cast send $USDC "transfer(address,uint256)" $TARGET 1000000 \
  --from $WHALE --unlocked --rpc-url $FORK
cast rpc anvil_mine 12 --rpc-url $FORK                         # advance confirmations
cast rpc evm_increaseTime 86400 --rpc-url $FORK                # timelocks / expiries
```

Anvil's default accounts (`anvil` prints them) have public test keys; using them on the fork is fine and never acceptable anywhere else.

## Proof-of-Concept Test

```solidity
// test/SeamPoC.t.sol  — run: forge test --fork-url http://127.0.0.1:8545 -vvvv
pragma solidity ^0.8.20;
import "forge-std/Test.sol";

interface IERC20 { function balanceOf(address) external view returns (uint256); function transfer(address,uint256) external returns (bool); }

contract SeamPoC is Test {
    IERC20 constant TOKEN = IERC20(0x0000000000000000000000000000000000000000); // set
    address constant USER_ACCOUNT = address(0);                                // set
    address constant OWNER = address(0);                                       // set

    function test_directSpendBypassesApiControl() public {
        uint256 beforeBal = TOKEN.balanceOf(USER_ACCOUNT);
        vm.prank(OWNER);
        // call the account directly, outside the product API
        (bool ok,) = USER_ACCOUNT.call(abi.encodeWithSignature(
            "execute(address,uint256,bytes)", address(TOKEN), 0,
            abi.encodeCall(IERC20.transfer, (address(0xBEEF), beforeBal))));
        assertTrue(ok);
        assertEq(TOKEN.balanceOf(address(0xBEEF)), beforeBal);
    }
}
```

Setup: `forge init --no-git poc && cd poc` (needs network for forge-std; otherwise `forge install` is unavailable — fall back to `cast` sequences).

## Static Analysis

```bash
solc-select install 0.8.24 && solc-select use 0.8.24
slither ./contracts --solc-remaps "@openzeppelin=node_modules/@openzeppelin" --json /workspace/slither.json
slither . --print human-summary,function-summary
slither . --detect arbitrary-send-erc20,unprotected-upgrade,suicidal,controlled-delegatecall
```

Treat slither output as leads; confirm each on the fork.

## Pitfalls

- Unpinned forks make results unreproducible — always `--fork-block-number`.
- Fork RPC rate limits: cache with fewer calls; `anvil --compute-units-per-second` to throttle.
- Chain id: pass the real chain id so EIP-712 domains and signatures match the target chain.
- Tokens with blacklists/pausing (USDC, EURC) — impersonating a blacklisted holder fails; pick another holder.
