---
name: smart-account-wallets
description: Smart-account / ERC-4337 / EIP-7702 wallet testing — session keys, paymasters, bundler/relayer trust, EIP-712/ERC-1271/permit signature replay, approval abuse, withdrawal allowlist bypass via direct execution, guardians, modules
---

# Smart-Account Wallets

Modern consumer wallets give each user a smart account (ERC-4337, Safe, ERC-7579 modular, or an EOA upgraded with EIP-7702) and run a backend that sponsors gas (paymaster), relays operations (bundler/relayer), issues session keys and enforces product rules (limits, withdrawal allowlists, 2FA). The core question is: **which rules does the contract enforce, and which ones only the API?** Any rule enforced only off-chain is bypassable by whoever can produce a valid signature for the account without going through the API.

Rules: authorized targets and test accounts only; all state-changing contract calls on a local anvil fork (`http://127.0.0.1:8545`) pinned to a block; public RPCs read-only; no real keys or funds.

Tools: `evm_inspect_contract` (proxy, owner, modules, roles), `evm_fetch_source` + `evm_slither`, `evm_address_privileges` for owners, session-key signers and paymaster signers, `evm_simulate` / `evm_forge_poc` for fork proofs.

## Attack Surface

- Contracts: account factory (CREATE2), account implementation and proxy, modules/plugins/hooks, session-key validator, paymaster, entry point version, token contracts, settlement/vault
- Backend: `/userops` (build/sign/sponsor/submit), `/session-keys`, `/withdrawals`, `/allowlist`, `/guardians`, `/recovery`, `/sponsor`
- Signers: device keys (passkeys/WebAuthn/secure enclave), MPC/TSS shares, backend co-signer, session keys
- Off-chain signatures: EIP-712 typed data, `personal_sign`, ERC-1271 `isValidSignature`, EIP-2612 `permit`, Permit2

## Methodology

### 1. Inventory and pin

```bash
anvil --fork-url $READ_RPC --fork-block-number $BLOCK --host 127.0.0.1 --port 8545 &
# implementation behind an EIP-1967 proxy
cast storage $ACCOUNT 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url http://127.0.0.1:8545
cast code $ACCOUNT --rpc-url http://127.0.0.1:8545 | head -c 200
cast call $ACCOUNT "entryPoint()(address)" --rpc-url http://127.0.0.1:8545
```

Get verified source with `evm_fetch_source` (or the repo), and the proxy/owner/module layout with `evm_inspect_contract`. List: who can call `execute`/`executeBatch`, which validators/modules are installed, which signatures `validateUserOp` accepts.

### 2. Allowlist / limit / 2FA bypass via direct execution

- If the user (owner key, passkey, MPC share they control, or a session key) can sign a UserOp or call `execute` directly, the API's withdrawal allowlist, daily limit and 2FA are advisory. Prove it on the fork: impersonate the owner, transfer to a non-allowlisted address, show success.
- Check whether the allowlist lives in a module/hook on-chain; if so test its edge cases (delegatecall targets, batch calls, token `approve` + third-party `transferFrom`, ERC-777 hooks, `permit`).
- Allowlist change flow: delay or 2FA required? Race add-address + withdraw; change via another API version or the mobile endpoint; address normalization (checksum, case, ENS resolved at add time vs use time, same address on another chain).

### 3. Session keys

- Scope enforced on-chain? Target contract, selector, value, token, amount, expiry, number of uses. Use the session key on the fork outside its scope (other selector, other token, after expiry).
- Revocation: does `DELETE /session-keys/{id}` revoke on-chain, or only in the backend? After API revocation, sign a UserOp with the old key on the fork.
- Session key storage: returned to the client in full? Logged? Reused across devices?

### 4. Paymaster and sponsorship

- Backend-signed sponsorship (`paymasterAndData` with signature over userOp hash + validUntil): replay the same sponsorship for a different callData; check validUntil/validAfter and chain id are in the signed hash.
- Sponsor arbitrary calls: request sponsorship for an op that calls a different contract (drain paymaster deposit via gas, or have the product pay for attacker actions).
- ERC-20 paymaster: exchange rate source, rounding, post-op charge failure (`postOp` revert) leaving gas unpaid.

### 5. Signature replay

- EIP-712 domain: `chainId` and `verifyingContract` present and checked? Replay the same signature on another chain fork or another account instance.
- Nonces: per-account, per-key, 2D nonces (4337 key/sequence) — reuse a nonce key; cancel semantics.
- ERC-1271: does `isValidSignature` bind to the account (wrapping the hash with the account address)? A signature valid for account A accepted for account B (same owner) is replayable.
- Permit / Permit2: backend-requested permits with unlimited amount or far deadline; permits signed in the app for one purpose usable for another spender.

### 6. Approvals

- Enumerate allowances from user accounts to product contracts (`allowance(owner, spender)`); an infinite allowance to an upgradeable or backend-controlled spender means the backend (or whoever compromises it) can pull any amount — note it as a trust boundary in the threat model.
- Can a user get the product's spender to `transferFrom` someone else's tokens (missing `from == msg.sender` binding)?

### 7. Recovery, guardians, modules, 7702

- Guardian/recovery: who are guardians (product backend?), timelock length, can recovery be initiated via API for another user's account?
- Module install: can a module be added via a sponsored op without the owner's main key? Can a module call `execute` with delegatecall into arbitrary code?
- EIP-7702: delegation target trusted? Re-delegation possible by the product? Storage collisions between delegate implementations.

### 8. Read UserOperations from traffic

Capture `eth_sendUserOperation` / `/userops` requests in Caido; decode:

```bash
cast calldata-decode "execute(address,uint256,bytes)" <callData>
cast 4byte-decode <inner calldata>
cast call $ENTRYPOINT "getUserOpHash((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes))(bytes32)" "<packed op>" --rpc-url http://127.0.0.1:8545
```

Compare what the backend built with what the user intended (see `signing_ux_trust`).

## Validation

Fork-based proof: anvil started at a pinned block, the exact calls (impersonation is fine for owner/session keys the user legitimately holds), traces (`cast run`), and balances before/after. For API-side bugs, the request/response pair plus the on-chain consequence on the fork.

## False Positives

- Allowlist enforced only off-chain for a *custodial* account where the user holds no signing material — then the API is the only path; test the API instead.
- Owner-only actions working for the owner — expected; the issue is the API's promise (limits/2FA) not matching chain capabilities, rate it by what the product claims.

## Coverage

```
record_coverage(surface="seam:withdrawal-allowlist/smart-account", risk_area="allowlist bypass via direct execute", outcome="reported", evidence="report #<id>; fork block N; owner passkey-signed userOp to non-allowlisted address succeeded")
```

`amend_threat_model` with which rules are on-chain vs API-only — other agents depend on it.

## Pro Tips

- Check entry point version and account implementation against known-vulnerable releases.
- Bundler `eth_estimateUserOperationGas` errors leak validation logic — useful for mapping validators.
- The factory's `getAddress(owner, salt)` lets you predict any user's account address — combine with deposit/IDOR tests in `custody_kyc_boundary`.
