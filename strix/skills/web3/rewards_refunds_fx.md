---
name: rewards-refunds-fx
description: Refund, cashback, rewards and FX accounting abuse in fintech/crypto card apps — refund over capture, cashback on reversed spend, circular reward flows, rounding direction across EURC/USDC/EUR decimals, stale quote and quote-ID replay, fee basis
---

# Refunds, Rewards and FX Accounting

Money that the product creates (cashback, rewards, promos), returns (refunds, reversals) or converts (EUR ↔ EURC ↔ USDC ↔ ETH, cash ↔ crypto mode) is computed by code that runs off-chain and is often settled on-chain later. Each computation has a basis (gross or net, captured or authorized, quote or spot) and a rounding direction. Abuse means making those computations create value: earn on activity that was undone, convert in a loop that rounds in your favour, or reuse a price after it moved.

Rules: authorized targets and test accounts only; card activity only through issuer sandbox/test endpoints; swaps and transfers on staging/testnet or a local anvil fork; no real funds.

Tools: `evm_decode` for swap/route calldata, `evm_simulate` to replay a conversion or reward payout on the fork and read the exact amounts.

## Attack Surface

- Rewards engine: cashback % per merchant/category, tiers, streaks, referral bonuses, staking/yield accruals, reward token payouts
- Refunds/reversals: issuer refunds, chargebacks, merchant credits, internal "undo" of transfers
- FX/convert: `/quotes` (quote id, rate, TTL), `/convert`, swap routes, cash ↔ crypto mode, card spend in non-EUR currency
- Fees: network fee estimates, spread, FX markup, withdrawal fees, minimums
- Settlement of rewards: off-chain ledger credit vs on-chain reward-token transfer

## Methodology

### 1. Rewards on undone activity

- Purchase → cashback credited → refund/reversal: is the cashback clawed back? If the clawback is ledger-only, withdraw the cashback on-chain first.
- Partial refund: clawback proportional or none?
- Authorization that never captures (expires): is cashback paid at auth time?
- Self-dealing: pay your own merchant account / your own second account (P2P presented as purchase), top-up then spend at a category with high cashback, internal transfers counted as spend.

### 2. Circular and referral flows

- A→B→A transfers, convert EURC→USDC→EURC, deposit-withdraw loops: do any count toward rewards, tiers or volume promos?
- Referral bonus on accounts that never complete KYC or are later closed; same device/payment instrument across referrals.

### 3. Rounding direction

- Find the smallest unit each side uses: fiat 2 decimals, EURC/USDC 6, ETH 18, internal ledger maybe 4 or 8.
- Convert amounts that round across a boundary, e.g. 0.005 EUR, 0.0000005 USDC, and amounts like 1.0049999: does each leg round half-up, half-even, or always in the user's favour?
- Loop: convert X → Y → X many times with the minimum amount; plot the balance. A monotone increase is a finding; quantify gain per loop vs fees/limits.
- Split payments: 3 × 0.333 vs 1 × 1.00 — fee or cashback per transaction rounded separately.

### 4. Quotes and stale prices

- Request a quote, wait past its stated TTL, execute: accepted? At the old rate?
- Execute the same `quote_id` twice, in parallel, or for a different amount/asset/user than quoted.
- Quote in cash mode, execute in crypto mode (or vice versa); quote on chain A executed on chain B.
- Card spend in USD with FX at auth vs at capture: which rate is applied to the refund? Refund at a more favourable rate than the purchase = profit.

### 5. Fee basis

- Fees computed on net after rewards, or on gross? Fee charged on auth and refunded on reversal twice?
- Network fee estimate supplied by the client or quote API, then the actual on-chain fee differs — who pays the difference; can the client set it to zero?

### 6. Refund integrity

- Refund > capture, refund in a different currency, refund to a different wallet/asset, multiple refunds against one capture (concurrent), refund after account mode switch.

### 7. Promos

- Stack promo codes, apply after purchase, apply to refunded purchases, race the "first transaction" bonus with parallel first transactions.

## Validation

Show a closed loop with numbers: starting balances, each step (request/response, quote ids, tx hashes on fork/testnet), ending balances, net gain per loop, and what limits cap it (daily limits, KYC tier caps). A one-cent gain is a finding only if it repeats or scales; report the scaling evidence.

## False Positives

- Rewards in "pending" state that are reconciled before becoming withdrawable.
- Rounding gains smaller than the per-operation fee — show net, not gross.
- Documented promotional behaviour; check terms before rating.

## Coverage

```
record_coverage(surface="seam:fx/eurc-usdc", risk_area="rounding direction convert loop", outcome="no_issue_found", evidence="200 min-amount round trips; balance decreased by fee each loop; rounding half-even on both legs")
```

## Pro Tips

- Read the mobile app/JS for client-side cashback/fee previews; the formula is often shipped to the client verbatim and reveals the basis and rounding.
- Watch for amounts serialized as JSON floats; `0.1 + 0.2` style errors in the backend show up as off-by-one base units at scale.
- Compare the reward payout on-chain (reward token transfer) with the ledger credit — two separate computations can disagree.
