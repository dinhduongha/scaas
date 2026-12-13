### NET-NEAR-0029 — NEAR clients: per-token key-op fan-out, nonce 0, strict passkey assertion
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/near.md#NET-NEAR-0029 · superseded-by: —

**Rule.** Task 18 choices and its quick ruling (controller 2026-10-29): digest = sha256 of the full labelled encoding
(Rust and QML take the encoded op); `relay_ref` target = `u8 len ‖ account id`; `keyOpFanOut(keyOp, tokens, nonces)`
per-token nonces (a missing one refused), ops 6–12 only; nonce 0 enforced in `buildPayMeta` and the relay-fee
builders; `passkeyAssertion` checks challenge, strict UTF-8 and `webauthn.get`, low-s, `clientDataJSON` verbatim, one
P-256 verify test; router / executor / `add_key_native` refusals stay node-side. Status: BUILT (`3ec86cfe`,
`1c7344b4`).
**Why.** Keys live per token on NEAR (spec R9), so a client that rotates a key must rotate it on every token.
**Cost if wrong.** A key left on one token keeps authority there until removed.
**Source.** near-algorand Task 18 report and review.
