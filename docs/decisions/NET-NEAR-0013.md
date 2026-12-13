### NET-NEAR-0013 — NEAR: ed25519 via NEP-413, secp256k1 via ecrecover, P-256 in wasm behind a spike gate
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0013 · superseded-by: —

**Rule.** Signatures (controller call, accepted by the owner): `env::ed25519_verify` over the NEP-413 hash of
`"scaas.metaop.v1:" ‖ hex(digest)` (recipient = the token, nonce = the digest), `env::ecrecover` over the digest, P-256
passkeys verified in wasm (RustCrypto `p256`) per NET-ALL-0004 (UP and UV, the bounded grammar with its closing `}`,
exact origin, low-s); NEP-635 `p256_verify` is not used. The plan's first task was a spike and a hard gate (controller
call, owner: the controller chooses): a two-passkey `relay_fee_<entry>` must fit 300 Tgas per transaction (not nearcore 2.11's
1 PGas: no chain's own limit is assumed). Result: 42.271 Tgas modelled, 19.991 / 20.005 Tgas per verify (GATE PASS,
`a2a64668`). Wallet support checked 2026-10-29: NEP-413 is Final, wallets expose `signMessage` through Wallet Selector
and sign with a full-access key; SCaaS registers that key as its own record key. Status: BUILT (T1, T5 `fa81e0a2` /
`6c9e1453` / `6da4e0bb`).
**Why.** NEP-635 is a draft and chain-specific; customer chains may not have it. NEAR access keys cannot be read on
chain, so the wallet's key must be a SCaaS record key.
**Cost if wrong.** A cheaper host P-256 would raise the msig caps; the verifier is one module.
**Source.** spec §0, §3.5, §11; near-algorand Task 1 and 5 reports; NEP-413.
