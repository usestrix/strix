---
name: card-onchain-race
description: Debit/Visa card authorization hold vs concurrent on-chain withdrawal or spend in crypto-backed card products — double spend across ledger and chain, refunds after withdrawal, reversals, mode switches, parallel request timing
---

# Card Authorization vs On-Chain Spend

Crypto-backed card products fund card spending from a balance that also lives on-chain (USDC/EURC in a smart account, or a ledger backed by an omnibus wallet). The card network works on the issuer's clock — authorization, hold, incremental auth, capture days later, reversal, refund — while the chain works on block time and the user may move funds without asking the backend. Double spend appears when a card hold only exists in the ledger while the tokens remain movable on-chain, or when a refund/reversal credits value already withdrawn.

Rules: authorized targets only; card flows only with the issuer sandbox / test cards and the product's simulated-transaction endpoints — never a real card transaction; on-chain actions only on a local anvil fork or the staging chain with test tokens; never broadcast to a public mainnet.

Tools: `evm_simulate` for the on-chain spend during an open hold (impersonating the user's account on the fork), `evm_address_privileges` to see which settlement contracts hold allowances over the user's funds.

## Attack Surface

- Issuer webhooks/callbacks: `authorization.request` (real-time approve/decline), `authorization.updated`, `clearing`/`capture`, `reversal`, `refund`, `force_post`
- Real-time auth decision service: reads which balance? ledger, chain `balanceOf`, cached value?
- Settlement: when and how tokens leave the user's account (pull via allowance, backend-signed transfer, session key, batched sweep)
- User-controlled on-chain paths: direct smart-account `execute`, token `transfer` from user key, withdrawal API, swaps, module/session-key operations
- Card controls: freeze/unfreeze, limits, cash ↔ crypto mode, funding asset selection (EURC vs USDC)

## Map the Lifecycle First

For one simulated purchase record: auth decision time, which balance was checked, what was reserved (ledger hold? on-chain lock? allowance?), when the on-chain debit happens (at auth, at capture, batched daily), and what happens if capture exceeds the hold. Write the answer into the threat model (`amend_threat_model`) — "hold is ledger-only and settlement pulls via allowance at capture" is the root of most findings here.

## Methodology

### 1. Spend the held funds on-chain

1. Account A has 100 test EURC. Trigger a sandbox authorization for 90 (issuer sandbox "simulate authorization" or product test endpoint).
2. While the hold is open, move 90 out on-chain: direct `execute` on the smart account (if the user controls a key/session key), or the withdrawal API.
3. Trigger capture. Observe: capture fails and who absorbs the loss? Ledger goes negative? Settlement pulls from omnibus instead of the user?

On a fork mirroring staging:

```bash
cast rpc anvil_impersonateAccount $USER_OWNER --rpc-url http://127.0.0.1:8545
cast send $SMART_ACCOUNT "execute(address,uint256,bytes)" $EURC 0 \
  $(cast calldata "transfer(address,uint256)" $ATTACKER_EOA 90000000) \
  --from $USER_OWNER --unlocked --rpc-url http://127.0.0.1:8545
```

### 2. Race authorization against withdrawal

- Fire the withdrawal API request and the auth simulation in the same instant (single-packet / last-byte sync, HTTP/2 multiplexing). Repeat 20–50 times; count cases where both succeed for more than the balance.
- Same for two concurrent authorizations, auth + swap, auth + internal transfer, auth + mode switch.

### 3. Reversals, incremental auths, partial captures

- Incremental auth (hotel/fuel) above the remaining balance: re-checked or auto-approved?
- Partial capture then reversal of the full amount: is the reversal credited in full (credit > debit)?
- Reversal after the user already withdrew the released hold: double credit?
- Force-post / offline transactions with no prior auth: what balance is debited and can it go negative without recovery?

### 4. Refunds after withdrawal

- Purchase captured → user withdraws everything on-chain → merchant refund arrives. Is the refund credited to ledger and withdrawable again? Combined with a cashback on the original purchase (see `rewards_refunds_fx`), is net value created?
- Refund larger than the original capture or in a different currency.

### 5. Mode and asset switches

- Switch cash ↔ crypto, or the funding asset (EURC → USDC), between auth and capture: does capture debit the new asset at a stale amount or FX rate, or debit nothing?

### 6. Freeze/limits

- Freeze card, then complete a pending capture or incremental auth; change limits concurrently with authorizations.

## What You Can and Cannot Prove Without a Real Card Network

- Can prove: the auth decision logic (via sandbox/simulation endpoints), ledger effects of webhooks you can legitimately trigger in sandbox, on-chain movability of held funds, concurrency windows.
- Cannot prove without production: issuer-side risk controls and network-level velocity rules. State that limitation in the report instead of claiming end-to-end loss.
- Never forge issuer webhooks against production; testing webhook authenticity belongs to `deposit_crediting` and runs only on the in-scope staging endpoint.

## Validation

Two-account, timestamped evidence: hold created (sandbox id), on-chain movement (fork/staging tx hash + trace), capture/reversal result, final ledger and chain balances showing value spent twice or a loss for the product. For races include the attempt count and success count.

## False Positives

- Holds that are enforced on-chain (allowance reduced, funds escrowed, session key revoked) — the on-chain move fails; that is the control working.
- Negative balances the product explicitly recovers (collections, auto-debit of next deposit) with documented limits — rate by the unrecoverable amount and limits, not the raw negative.

## Coverage

```
record_coverage(surface="seam:card-hold/eurc", risk_area="on-chain spend during open authorization", outcome="reported", evidence="report #<id>; hold ledger-only, execute() moved 90 EURC at block N, capture debited omnibus")
```

## Pro Tips

- The issuer sandbox often exposes "simulate authorization/clearing/refund" — use it to drive the off-chain side deterministically.
- Look at what token approvals the user's account has granted to the settlement contract; a pull-at-capture design is inherently racy unless the account is locked.
- Ask what happens at the card-decline boundary: an auth service that times out to "approve" (stand-in processing) is the widest window.
