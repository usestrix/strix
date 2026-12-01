---
name: hybrid-web3-coordination
description: Root/coordinator playbook for hybrid fintech-crypto products (embedded or smart wallets, card, bank/on-ramp, smart contracts) — builds the web2→web3 asset map, expands each wallet address into its on-chain privileges, and spawns agents per web2-step × on-chain-privilege branch with per-seam coverage
---

# Hybrid Web2/Web3 Coordination

Playbook for products that move value both off-chain and on-chain: apps with an internal/embedded or smart wallet, a debit card, cash and crypto modes, bank/SEPA deposits, on/off-ramps, refunds and cashback, stablecoin and ETH balances. The expensive bugs sit where an off-chain control (API authz, key-recovery flow, ledger, card hold, KYC tier, withdrawal allowlist, webhook) guards something on-chain (an address that holds funds, allowances or privileged roles). A web-only agent sees "IDOR on /wallet/recover"; a contracts-only agent sees "address 0xA has MINTER_ROLE". Only the combination shows "any user can recover the key of the address that can mint". This playbook makes that combination the unit of work.

## Ground Rules (state them in every task you delegate)

- Only the in-scope assets of this engagement. Token contracts, bridges, card processors or on-ramps the product integrates are third parties: observe how the product uses them; do not attack them.
- Every state-changing on-chain action runs on a local anvil fork started with `evm_fork` (loopback only). Public RPCs are read-only inputs. Broadcasting to a public network is refused by the tools and forbidden regardless.
- **Recovered key material** (private keys, seed phrases, MPC/TSS shares, decrypted key blobs, session-key secrets) obtained through an in-scope API is evidence of the web2 bug, nothing more. Never use it to sign anything, never store it in notes, reports, the asset map or files outside the sandbox, never send it anywhere. Prove the on-chain impact by impersonating the address on the fork (`evm_simulate` does this). In reports, redact it (first/last 4 characters at most) and describe how it was obtained.
- No real funds, no real card transactions — test/sandbox accounts, the card issuer's sandbox and fork state only.

## Phase 1 — Web2→Web3 Asset Map

Tell every web/API agent (whatever its other skills) to call `record_web3_asset` whenever it sees a wallet-related artifact, and to `list_web3_assets` before starting so it builds on what others found:

| kind | examples |
|---|---|
| `wallet_address` | embedded/app-managed wallet per user, smart account, service hot wallet, omnibus, treasury, fee collector |
| `deposit_address` | per-user deposit addresses, counterfactual accounts |
| `key_export_endpoint`, `key_recovery_flow`, `mpc_share_endpoint` | "export private key", "backup to cloud", "recover wallet", share download/rotation |
| `session_key_api`, `signer_service`, `relayer`, `paymaster` | services that sign or submit on-chain on behalf of users or the product |
| `signing_action` | API actions that cause a signature (withdraw, swap, card settle, claim rewards) and who signs |
| `contract` | contracts the frontend/backend calls (from JS bundles, API responses, config) |

Set `key_material_recoverable=true` on a wallet entry when an in-scope API path can yield its signing material (with `details` saying how and under which preconditions — never the material), and link the endpoint entry via `linked_to`.

## Phase 2 — Address → Privilege Expansion

For every `wallet_address`/`deposit_address`/`signer_service` address in the map (start with the ones flagged recoverable, then service and treasury addresses), a contracts agent runs:

1. `evm_fork(action="start", rpc_url=<read RPC>, block=<pinned>, chain_id=<id>)` once per chain (share the fork name with other agents).
2. `evm_address_privileges(address, rpc="fork", contracts=[known product contracts], tokens=[USDC, EURC, ...])` — allowances it holds and grants (ERC-20/721, Permit2), AccessControl roles, ownerships, Safe ownership/modules, proxy admin rights. Edges land in the asset map automatically (kind `privilege`).
3. For each contract reached: `evm_inspect_contract` (proxy implementation/admin, owner, role members, timelock roles), `evm_fetch_source` (verified source + ABI, privileged-function candidates), `evm_slither` on the staged source.

The result is the contract graph: address → contracts → privileged functions reachable by it. `list_web3_assets` returns it joined with the web2 side; its `seams` section lists every recoverable wallet with its privileges — those are the branches.

## Phase 3 — Branch Exploration

Spawn one agent per promising branch = (web2 step) × (on-chain capability). Examples:

- "key/MPC share of user wallet recoverable via `/v1/wallets/{id}/recover` for any user" × "that wallet holds an unlimited USDC allowance to the settlement contract" → can the attacker drain other users or the product?
- "IDOR lets user A trigger `signing_action` withdraw for wallet B" × "relayer signs whatever the API builds"
- "service signer key exposed via debug endpoint" × "signer has MINTER_ROLE / proxy admin / Safe owner"
- "session-key API issues keys without scope" × "smart account allows execute to any target"

Each branch agent: proves the web2 step against staging with two test accounts, then proves the on-chain impact with `evm_simulate(from_address=<the address>, ...)` on the fork, with `watch_tokens`/`watch_accounts` so the before/after balance diff is the evidence; uses `evm_forge_poc` for multi-step chains. Branch agents use the `evm_*` tools for every step they cover and fall back to raw Foundry commands in the shell only for gaps; a proof built only from shell Foundry commands leaves no privilege edges or balance-diff evidence in the asset map and is incomplete. Skills: the web side's skill (`custody_kyc_boundary`, `idor`, …) plus `smart_account_wallets` or `foundry_fork`.

Example spawn:

```
create_agent(
  name="Branch — recoverable embedded wallet × settlement allowance",
  task="Asset-map entry <id>: /v1/wallets/{id}/recover returns other users' key shares (prove with users A/B, redact). Wallet 0xW holds an unlimited USDC allowance to 0xS. On the fork, impersonate 0xW and show what 0xS-reachable functions move; balance diff for 0xW, 0xS and a victim. Never use the recovered material.",
  skills=["custody_kyc_boundary", "smart_account_wallets", "foundry_fork"],
)
```

## Phase 4 — The Other Seams

Also spawn at least one **seam analyst** (`ledger_reconciliation`, `deposit_crediting`, `card_onchain_race`, `foundry_fork`) for balance/deposit/card flows, and web agents for `rewards_refunds_fx` and `signing_ux_trust`. Map value flows into seams named `seam:<flow>/<asset>`:

| Flow | Seam skill |
|---|---|
| Crypto / bank deposit crediting | `deposit_crediting`, `ledger_reconciliation` |
| Card spend vs on-chain balance | `card_onchain_race` |
| Withdrawal / send / allowlist | `smart_account_wallets` |
| Swap, FX, cash↔crypto, rewards, refunds | `rewards_refunds_fx` |
| Onboarding, KYC, custody, key recovery | `custody_kyc_boundary` |
| What the app shows vs signs | `signing_ux_trust` |

## Threat Model

Write it (`save_threat_model`) with: source of truth for balances; who can move funds without the backend; which services sign on-chain and with which privileges; finality rules; attacker personas (unauthenticated, low-KYC user, KYC'd user with own wallet, holder of a leaked session key or recovered share, malicious dApp, spoofed webhook sender). Mark inferences; agents amend.

## Coverage and Reporting

- Every seam × risk and every explored branch ends in one `record_coverage` entry (`surface="seam:<flow>/<asset>"` or `surface="branch:<wallet>×<contract>"`).
- A finding that chains a web2 step with on-chain impact is **one report**: web2 request/response pairs (redacted), then the fork evidence (fork block, simulated call, balance diff, trace). Severity follows the combined impact — funds or privileged actions reachable by an attacker — not the web2 step alone; state the attacker preconditions.
- Before `finish_scan`: resolve `needs_follow_up` rows, call `list_web3_assets` and check every recoverable wallet and every privileged signer was expanded and either explored or explicitly ruled out. Include a per-seam/per-branch table in the final report.
