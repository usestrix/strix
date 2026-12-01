---
name: custody-kyc-boundary
description: Custody and KYC boundary testing in crypto wallet, card and banking apps — embedded-wallet key export/recovery/MPC-share APIs that hand out signing power, IDOR on wallets, cards, IBANs and deposit addresses, KYC tier enforcement and webhook spoofing, recovered-key-material handling
---

# Custody and KYC Boundary

Hybrid wallet products hold regulated data and money-moving capabilities behind two boundaries: **identity** (KYC tier decides what a user may do) and **custody** (who holds keys or key shares). The web/mobile API in front of them usually exposes many resource IDs — wallets, cards, virtual IBANs, deposit addresses, statements — and several client generations (web, iOS, Android, partner API). Broken object authorization, KYC state that can be forged or rolled back, and endpoints that leak signing material are the highest-impact web bugs in this class.

Rules: authorized targets only; at least two test accounts (ideally at different KYC tiers); never use real identity documents of others — use the KYC provider's sandbox test identities; no real funds. Any on-chain consequence (a withdrawal from a hijacked allowlist, a deposit to a derived address) is demonstrated on a local anvil fork (`http://127.0.0.1:8545`) or the staging chain with test tokens — never broadcast to a public mainnet.

## Attack Surface

- Resources: `wallet_id`, `account_id`, `card_id`, card token / PAN-reveal, CVV/PIN reveal, `iban` / virtual account, deposit addresses, transactions, statements/PDF exports, beneficiaries, recovery/guardian settings
- KYC: tiers and limits, onboarding steps, KYC provider (SDK + webhook), document upload, liveness, address proof, re-verification
- Custody: custodial (provider-held), MPC/TSS (device share + server share), non-custodial smart account (passkey owner) — and the endpoints that bridge them (export key, backup share, restore)
- Client generations: `/v1` vs `/v2`, mobile-only endpoints, partner/B2B2C APIs, internal admin APIs reachable from the internet

## Methodology

### 1. IDOR on financial resources

With accounts A and B: replay every A request that carries an ID with B's ID (path, query, body, GraphQL variables, headers like `X-Wallet-Id`). Prioritize:

- Card details/PAN/CVV reveal, PIN reveal or change, freeze/unfreeze, limits
- Statements and exports (often generated asynchronously — check the download URL's guessability and expiry)
- Beneficiaries/allowlist entries (add to B's allowlist = withdrawal hijack)
- Deposit address lookup (A gets B's address → deposits credited to B, or leaks B's on-chain history)
- IBAN/virtual account details

IDs: sequential ints, UUIDv1 (time-based), on-chain addresses (public!) used as resource IDs — an address is not a secret; `GET /accounts/0xB...` returning B's profile is an IDOR.

Predictable addresses: counterfactual smart accounts are `CREATE2(factory, salt(owner/userId), initCode)`. If the salt is the user id or email hash, any user's deposit address and history can be derived; check whether the API leaks the salt inputs.

### 2. KYC tier enforcement

- Find the per-tier limits (docs, app config, error messages). As a low-tier user, call higher-tier endpoints directly (card issuance, SEPA withdrawal, crypto send, higher amounts). Limits enforced only in the app UI are common.
- Split operations: many small transfers under the per-op cap but over the daily/tier cap; parallel requests to race the counter.
- Pre-KYC actions: receive deposits, get a deposit address, receive card refunds, earn rewards before KYC completes — then the funds are stuck or withdrawable without KYC?
- KYC state machine: resubmit, abandon, or downgrade during review; does `approved` stick after a later `rejected`? Can the client set `kyc_status` via profile update (mass assignment)?

### 3. KYC provider webhook and SDK trust

- Webhook authenticity (signature, timestamp, replay) on the in-scope backend endpoint — a forged `applicant.approved` for your own test account is enough proof; never target real users.
- Applicant binding: does the webhook map provider `applicant_id` → user safely, or trust a `userId` field from the payload? Can A start a session whose result is applied to B?
- Client-side SDK result trusted (app posts `{"status":"GREEN"}` to the backend)?

### 4. Custody and key material

- Endpoints returning private keys, seed phrases, MPC server shares, encrypted backups, or key-derivation inputs; check authz and step-up auth (re-login, 2FA) on them.
- Restore/recovery flows: can A initiate recovery of B's account? Is the recovery email/phone changeable without step-up?
- Custodial ↔ non-custodial migration: during export/migration, does the old custodial path still allow withdrawals?
- Passkey/WebAuthn registration: add a new passkey to the account without existing-factor confirmation = account takeover with on-chain consequences.

### 5. Embedded wallets: from API to signing power

The pattern with the largest blast radius: the app holds a wallet for the user (or for itself) and the user never sees a key — but an API can hand back the signing material or sign on the user's behalf.

1. Find every path that yields signing power: key export, "backup"/"restore", MPC/TSS share fetch or rotation, encrypted key blobs plus the endpoint that returns their decryption key or PIN-derived secret, session-key issuance, relayer/signer endpoints that sign whatever the API builds.
2. Test authorization on each with accounts A and B (IDOR on wallet id, missing step-up auth, recovery for another user's email/phone, share reconstruction from two endpoints, stale sessions).
3. Record each artifact with `record_web3_asset`: the endpoint (`key_export_endpoint`, `key_recovery_flow`, `mpc_share_endpoint`, `session_key_api`, `signer_service`) and the wallet address (`wallet_address`, `key_material_recoverable=true`, `linked_to` the endpoint entry, `details` = preconditions). This hands the address to the contracts side, which expands what it can do on-chain (`evm_address_privileges`).
4. Impact is what that address can do: its balances, allowances it holds over other users' or the product's tokens, roles and admin rights. Prove it on the local fork by impersonating the address (`evm_simulate`) — never with the recovered material.

**Recovered key material rules.** Treat any private key, seed phrase, MPC share, decrypted blob or session-key secret you obtain as toxic evidence: do not sign with it, do not save it to notes, the asset map, reports or files, do not send it anywhere, and stop retrieving more once the authorization bug is proven (one test account of your own is enough; never pull material for real users). In the report show the request/response with the material redacted to at most its first and last 4 characters.

### 6. Partner and legacy APIs

- B2B2C partner APIs: tenant isolation (partner X reading partner Y's end users), partner keys in mobile apps.
- Old API versions still deployed with weaker checks; mobile endpoints without the web's step-up.

## Validation

Two-account request/response pairs showing B's data or B's money-moving capability accessed by A, with the specific sensitive fields (redact real PAN/PII in the report; test data only). For KYC bugs, show the forbidden action succeeding at the low tier, with the tier evidence.

## False Positives

- Public on-chain data (balances, tx history of an address) shown for an address you supplied — public by nature, unless it links the address to another user's identity.
- Masked card numbers (last 4) — not sensitive alone.

## Coverage

```
record_coverage(surface="seam:custody-kyc/card", risk_area="IDOR card reveal", outcome="ruled_out", evidence="card_id bound to session user in CardPolicy.can_view (api/cards/policy.py:41); A→B returns 404 on all 6 card endpoints")
```

`amend_threat_model` with the custody model (who holds which key/share) once you have established it.

## Pro Tips

- Diff the web and mobile clients' API calls; the mobile app often uses older or different endpoints.
- Look for KYC tier in JWT claims — and whether the backend re-reads it or trusts a stale token after downgrade.
- Statement PDFs and CSV exports often bypass the authz layer used by JSON endpoints.
