---
name: deposit-crediting
description: Crypto and fiat deposit crediting tests for wallets, exchanges and on-ramps — confirmations and reorgs, Transfer-event parsing, fake tokens, bank/on-ramp/card webhook spoofing and replay, idempotency and double credit
---

# Deposit Crediting

A deposit is the moment an external fact (an on-chain transfer, a SEPA credit, an on-ramp purchase, a card refund) becomes spendable ledger balance. Every input to that decision is attacker-influenced: the chain data the indexer parses, the webhook the processor sends, the reference text on a bank transfer, and the timing of retries. The goal is a credit that is larger than, earlier than, more frequent than, or entirely without the backing external fact.

Rules: authorized targets and test accounts only; produce chain events on a local anvil fork or the product's testnet/staging chain with test tokens; never send to or from mainnet; never use real bank or card funds — use the provider sandbox.

Tools: `evm_fork` (pinned fork), `evm_simulate` (impersonated deposit transfers with balance diff), `evm_decode` (receipts and logs the indexer parses); record deposit addresses with `record_web3_asset(kind="deposit_address")`.

## Attack Surface

- Deposit address issuance: `/deposit-address`, per-chain/per-asset addresses, memo/tag-based deposits
- Indexer / listener: Transfer log parsing, native ETH via traces, confirmations, chain reorg handling, multiple chains (Ethereum, Base, Arbitrum, Polygon...)
- Webhooks: on-ramp (order completed), bank/virtual IBAN (credit received), card issuer (refund, reversal), custody provider (deposit detected)
- Reference matching for bank transfers: free-text reference, IBAN-to-user mapping
- Retry/queue layer: at-least-once delivery, dead-letter re-drive, manual "re-sync deposit" endpoints

## Methodology

### On-chain deposits

1. **Confirmations and finality**: deposit on the staging chain/testnet and poll the API per block. Note the block depth at which the balance becomes spendable vs merely visible. On a fork-backed staging setup, revert the deposit (`evm_snapshot`/`evm_revert` or `anvil_reorg` where the indexer reads the fork) and check whether the credit is reversed and whether it could be spent in between.
2. **Reverted-but-logged and failed transactions**: a transaction that emits `Transfer` then reverts produces no log on-chain, but indexers reading mempool/traces or trusting `eth_getTransactionReceipt` without `status` may credit it. Send a deposit that reverts (insufficient gas, revert after transfer in a helper contract) and check.
3. **Token spoofing**: deploy a fork/testnet ERC-20 with the same `symbol()`/`name()`/`decimals()` as USDC/EURC and send it to the deposit address. Is the token matched by contract address and chain id, or by symbol?
4. **Log parsing**: one transaction with several `Transfer` logs (batch/multicall), a transfer *from* the deposit address in the same tx, a fee-on-transfer token where the amount received < logged amount, ERC-777 hooks, a native ETH deposit via an internal call (no log) — is the credited amount what actually arrived?
5. **Address/memo confusion**: deposit to another user's address with your memo (or vice versa); deposit on chain B to an address issued for chain A (same address on all EVM chains — is it credited, lost, or credited twice?).
6. **Dust and minimums**: deposits below the minimum — are they credited later in aggregate, or does a sweep fee exceed them (griefing)?

```bash
# Fork: impersonate a funded holder and deposit test USDC to the target's deposit address
cast rpc anvil_impersonateAccount $HOLDER --rpc-url http://127.0.0.1:8545
cast send $USDC "transfer(address,uint256)" $DEPOSIT_ADDR 1000000 --from $HOLDER --unlocked --rpc-url http://127.0.0.1:8545
cast receipt <txhash> --rpc-url http://127.0.0.1:8545 logs
```

### Webhooks (on-ramp, bank, card, custody)

1. **Authenticity**: send the webhook without signature, with signature over a different body, with the timestamp header changed, with HMAC computed using an empty key, with JWT `alg:none` — any accepted credit is critical. Find the webhook URL via JS bundles, mobile app config, docs, or error messages; never guess against unrelated hosts.
2. **Replay**: resend a captured legitimate webhook (from the provider sandbox) unchanged; then with a new event id but same payment id; then with the same event id after the dedup TTL. Each should credit at most once.
3. **Status regression and reorder**: `completed` → `pending` → `completed`; `refunded` before `completed`; `failed` then `completed` — does each transition move money?
4. **Amount/currency trust**: does the backend use the amount in the webhook body or re-fetch the order from the provider API? Change currency `EUR`→`USD` or decimals and see what gets credited.
5. **Cross-tenant**: a webhook for user A's order with user B's `customer_id`/`wallet_id`.

### Bank / SEPA deposits

- Reference parsing: reference matching another user's code, multiple codes in one reference, case/whitespace/unicode variants.
- Returns and recalls: a credited SEPA transfer that is later returned — is the ledger debited, and can the credit be withdrawn on-chain before that?

### Idempotency under concurrency

- Fire the same webhook N times in parallel (single-packet / last-byte sync) and trigger "resync deposit" endpoints concurrently with the indexer. Count credits.
- Check idempotency keys are scoped to the provider event and persisted (DB unique constraint), not an in-memory cache that resets on deploy.

## Validation

Report with: the external fact (tx hash + block on fork/testnet, or sandbox payment id), the number of credits observed, ledger/API balances before/after, and proof the credited value could be spent or withdrawn. For webhook bugs include the exact request and the resulting balance change on a test account.

## False Positives

- A credit that appears as "pending" and is not spendable until finality.
- Duplicate webhook accepted with 200 but deduplicated (balance unchanged): verify the balance, not the status code.
- Testnet-only shortcuts that are configuration (e.g. 0 confirmations on testnet) — confirm the production policy from docs/config before rating.

## Coverage

```
record_coverage(surface="seam:deposit-crediting/usdc-base", risk_area="webhook replay double credit", outcome="ruled_out", evidence="event_id unique index (migrations/2024_..._deposits.sql); 20 parallel replays → 1 credit")
```

When you learn the finality rule or which component decides a credit, `amend_threat_model` with it.

## Pro Tips

- Ask: what does the system do if the same fact arrives via two channels (indexer and custody-provider webhook)? Two consumers, one credit is a common bug.
- Look for admin/ops "manual credit" or "re-scan block" endpoints exposed to normal users.
- Deposit addresses that are counterfactual smart accounts receive funds before deployment — check the credit logic handles undeployed accounts consistently.
