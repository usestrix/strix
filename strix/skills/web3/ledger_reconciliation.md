---
name: ledger-reconciliation
description: Off-chain ledger vs on-chain balance reconciliation testing for crypto wallets, card and fintech apps — drift, indexer lag, credit before finality, decimals, overdraft, cash/crypto mode switching
---

# Ledger Reconciliation

Hybrid wallet products keep two books: an off-chain ledger (database rows the API reads, card processor balances, "available" vs "pending") and on-chain state (token balances of the user's smart account or of an omnibus address). Whenever the product lets a user spend from one book while the other is authoritative, an attacker can try to spend the same value twice or spend value that does not exist. Your job is to find an experiment in which the API-reported balance and what the chain backs disagree in the attacker's favour, and to show the money effect.

Rules: authorized targets and test accounts only; state-changing on-chain actions only on a local anvil fork (`http://127.0.0.1:8545`); public RPCs are read-only; no real funds.

Tools: `evm_call` for on-chain balances (`balanceOf`, `decimals`) at a pinned block, `evm_fork` + `evm_simulate` for fork-side moves with a before/after diff, `list_web3_assets` for the users' wallet and deposit addresses other agents found.

## Attack Surface

- Balance endpoints: `/balances`, `/wallets/{id}`, `/accounts/{id}/available`, GraphQL `wallet { balance }`, mobile home-screen aggregates
- Spending endpoints that debit the ledger: card authorization, internal transfer (user→user by phone/email/tag), swap/convert, withdrawal, pay-by-link, savings/vault moves
- Reconciliation jobs: indexers, cron "sync balance from chain", event consumers (Transfer logs), card settlement files
- Account types: per-user smart account (counterfactual or deployed), per-user EOA deposit address swept to omnibus, pure omnibus with ledger sub-accounts
- Modes: "cash" (fiat-denominated, often EURC/USDC behind the scenes) vs "crypto" (token-denominated), and the conversion between them

## Establish the Source of Truth First

Answer and write into the threat model with `amend_threat_model(target, addendum)`:

1. Does `GET /balance` read the ledger, a cache, or the chain (`balanceOf`) live? Compare its value with the chain at the same moment and watch the lag after an on-chain change on a fork-backed staging chain or testnet.
2. Which operations write the ledger without touching the chain (internal transfers, card holds, rewards accruals)?
3. Which operations move tokens on-chain without the ledger knowing (direct smart-account execution, token `transfer` from the user's own key, approvals spent by a third party)?
4. How often and by what does reconciliation run, and what does it do on mismatch (clamp, flag, negative balance, silently overwrite)?

## Methodology

### 1. Build a balance-diff harness

Record both views around every action:

```bash
# Chain view (read-only RPC or local fork); USDC/EURC have 6 decimals, ETH 18
cast call $TOKEN "balanceOf(address)(uint256)" $USER_ACCOUNT --rpc-url $RPC
cast call $TOKEN "decimals()(uint8)" --rpc-url $RPC
cast balance $USER_ACCOUNT --rpc-url $RPC

# API view
curl -s -H "Authorization: Bearer $TOKEN_A" https://staging.example.test/api/v1/balances | jq
```

Normalize both to integer base units before comparing. Log timestamp, block number, API value, chain value, and the action taken.

### 2. Off-chain spend, on-chain still present

- Internal user→user transfer of X: does A's chain balance stay and only the ledger move? If the ledger is authoritative, can A still move the tokens on-chain directly (see `smart_account_wallets`) and keep the ledger credit at B?
- Card authorization hold: does it reduce the ledger only? Spend the same tokens on-chain while the hold is open (see `card_onchain_race`).

### 3. On-chain spend, ledger still shows funds

- If the user can execute on their smart account or holds the key of the deposit address: move tokens out directly (on a fork that mirrors staging, or on the staging chain with test tokens), then immediately spend the stale ledger balance via card/transfer/swap endpoints before reconciliation runs.
- Approvals: does an existing allowance let a spender pull funds the ledger thinks are available?

### 4. Credit before finality

- Deposit that is credited at 0–1 confirmations, then reorged/replaced/dropped: is the ledger reversed? Can it be spent before reversal? (See `deposit_crediting`.)

### 5. Decimals and units

- USDC/EURC 6 decimals vs ETH 18 vs fiat 2: send `1000000` and check whether the API shows 1.00 or 1000000.00; check conversions that multiply before dividing.
- Tokens with non-standard decimals or bridged variants (USDC.e vs native USDC) mapped to the same ledger asset.

### 6. Overdraft and negative balances

- Parallel debits from the ledger (card + transfer + swap) to drive available < 0; check whether negative balances are later "forgiven" or clamped to zero by reconciliation.
- Reconciliation that overwrites the ledger with chain value after an internal credit: do credited funds disappear for the victim or duplicate for the attacker?

### 7. Cash ↔ crypto mode switching

- Switching modes converts or relabels balances: does a switch during a pending operation (hold, withdrawal, deposit in flight) double-count the amount in both modes?
- Does the mode switch re-read the chain or trust the cached ledger?

## Validation

A finding needs: two test accounts or two sessions, a timeline (block numbers + API timestamps), API responses before/after, chain balances before/after, and the resulting state in which spendable value exceeded backed value (or a victim lost value). Fork transactions must include the anvil trace (`cast run <txhash> --rpc-url http://127.0.0.1:8545`).

## False Positives

- Display lag that never allows spending: drift is only a vulnerability if the stale side can be spent or withdrawn.
- "Pending" balances that are clearly separated and not spendable.
- Omnibus designs where per-user chain balances are expected to be zero; compare the omnibus total against the sum of ledger balances instead.

## Coverage

Record one entry per seam and risk, e.g.:

```
record_coverage(surface="seam:ledger/eurc", risk_area="API balance vs chain drift spendable", outcome="no_issue_found", evidence="balance endpoint reads balanceOf live at block N; debit endpoints re-check chain; 40 parallel debits never exceeded chain balance")
```

## Pro Tips

- Find the reconciliation interval empirically: make a fork-side change, poll the API every second, note when it converges.
- Read error messages for terms like `insufficient_available`, `ledger`, `hold`, `pending_settlement` — they reveal which book was checked.
- The sum of ledger balances vs the omnibus wallet's on-chain balance over time is the cleanest drift signal when you have admin/export access in staging.
