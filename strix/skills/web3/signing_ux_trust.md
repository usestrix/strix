---
name: signing-ux-trust
description: Client-side signing trust in wallet and crypto apps — what the web/mobile UI shows vs what is signed; backend-built calldata, UserOps and EIP-712 payloads, quote/route APIs, WalletConnect and deep links, token metadata and decimals display
---

# Signing UX Trust

In a smart-wallet product the user approves an *intent* on screen ("Send 50 EURC to Anna", "Convert 100 USDC to EUR") and the app signs bytes — calldata, a UserOperation hash, EIP-712 typed data — that were often built by the backend or a third-party quote API. If the client signs what the server sends without independently checking it against the displayed intent, then whoever controls or can influence that server response controls the user's funds. The test is a diff: displayed intent vs signed payload, under tampered inputs.

Rules: authorized targets and test accounts only; tamper with your own test session's traffic (Caido proxy / browser); any resulting transactions only on a local anvil fork or staging chain with test tokens.

Tools: `evm_decode` for captured calldata, UserOps and transactions; `evm_simulate` to show what a tampered payload does on the fork.

## Attack Surface

- Backend endpoints that return something to sign: `/userops/prepare`, `/transactions/build`, `/swap/quote` (with `tx.data`), `/permits`, `/typed-data`
- Client signing code: web (JS bundle with viem/ethers), mobile (React Native/Flutter/native), embedded wallet SDKs
- Inputs that reach the payload: recipient (address, ENS, phone/email resolved to address), amount and decimals, token address, chain id, spender, deadline, route
- External dApp requests: WalletConnect sessions, deep links (`app://send?to=..&amount=..`), in-app browser `eth_signTypedData_v4`/`personal_sign`
- Display sources: token symbol/name/logo from on-chain metadata or a backend list, contact names, ENS reverse records

## Methodology

### 1. Capture and decode the real payload

Proxy the app (Caido; agent-browser for web; device/emulator proxy for mobile). For each money action capture the server response that the client signs and the final signed object.

```bash
cast calldata-decode "transfer(address,uint256)" 0xa9059cbb...
cast 4byte-decode 0x...            # unknown selector
cast abi-decode "f()(address,uint256)" 0x...  # return data
# UserOp callData from a smart account
cast calldata-decode "execute(address,uint256,bytes)" <op.callData>
```

For EIP-712: compare `domain` (name, version, chainId, verifyingContract) and every `message` field against the UI.

### 2. Tamper the server response, not the request

Intercept the build/quote response and change one field at a time before it reaches the client: recipient, amount, token, spender, chain id, `verifyingContract`, deadline, the inner calldata of `execute`. Then:

- Does the UI still show the original intent? (client displays its local state, not the payload)
- Does the client sign anyway? Capture the signature and verify on a fork what it authorizes.

A client that signs a tampered payload while showing the original intent means the backend (or any MITM of that channel, or a compromised quote provider) can redirect funds — rate by who can influence that response (backend compromise vs third-party quote API vs reflected user input).

### 3. Reflected and third-party influence

- Quote/route APIs from aggregators: can a user-controlled parameter (slippage, referrer, `to`, permit data) cause a malicious `tx.data`? Is `tx.to` checked against an allowlist of routers?
- Recipient resolution: phone/email/username → address resolved server-side; can a user register an alias that collides (case, unicode, whitespace) with someone else's, so senders' displayed contact maps to the attacker's address?
- Token metadata: deploy a test token with symbol "EURC" or a long name with RTL characters; is it displayed as the real asset in history, balances or approval prompts?

### 4. Blind signing

- `personal_sign` of opaque hex, `eth_sign`, or typed data whose primary type is a generic `Message{bytes data}` — the user cannot know what they authorize. Check whether such a signature is accepted by the account's ERC-1271 or as a permit.
- Approval prompts showing "Approve EURC" without amount/spender, or showing amount with wrong decimals (6 vs 18).

### 5. External requests

- WalletConnect / in-app browser: can a dApp request a signature over a UserOp or typed data that moves funds while the prompt shows something benign? Is the requesting origin displayed and verified?
- Deep links: `send?to=&amount=&token=` prefilled and one-tap confirmed; check amount/decimals parsing and whether the confirmation screen is skippable.

## Validation

Evidence: the displayed intent (screenshot from agent-browser or captured UI state), the tampered server response, the signed payload decoded, and the fork transaction showing what that signature authorizes (different recipient/amount). Make clear which attacker position is required.

## False Positives

- Client recomputes and verifies calldata from local intent before signing and rejects mismatches — test this carefully; that is the control.
- Differences in formatting (rounding display to 2 decimals) where the signed amount equals the intent.

## Coverage

```
record_coverage(surface="seam:signing/send-eurc", risk_area="client signs backend-built calldata without intent check", outcome="reported", evidence="report #<id>; tampered recipient in /userops/prepare response signed while UI showed original contact")
```

## Pro Tips

- Search the JS bundle/mobile bundle for where the build response flows into `signTypedData`/`signUserOperation`; absence of any decode/compare step is a strong lead.
- Server-side "simulation" banners (e.g. "You will send 50 EURC") computed by the same backend that builds the payload do not count as independent verification.
