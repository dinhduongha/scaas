<a id="CLI-UAL-0052"></a>
### CLI-UAL-0052 — The signer spec's questions Q1 to Q10, answered 2026-11-05
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: decisions/CLI-UAL-0052.md#CLI-UAL-0052 · superseded-by: —

**Rule.** Every question as recommended, with its outcome.
- **Q1 Falcon keys from the seed:** T0 compares PQClean's seeded keygen with noble 0.7.1. Outcome: equal byte for byte (102 comparisons, 0 differ, negative control red; `e79af3a1`), so `ua-rs` calls a vendored PQClean (`clients/ua-rs/vendor/pqclean-falcon-seeded/`, T3b `1ce2b70e`; at the repository root's `vendor/pqclean-falcon-seeded/` since 2026-11-26, CLI-UAL-0066) and the Falcon vector rows stay. BUILT.
- **Q2 KEM key from the seed:** derived; a random key stays possible for an owner who wants deletion to bound something. BUILT (CLI-SGN-0043).
- **Q3 keystore KDF:** scrypt in the clientkeys vault v1 format. BUILT (CLI-UAL-0018).
- **Q4 browsers:** a wasm32 binding of `ua-rs` after the size and speed numbers; browsers sign with clientkeys until then. PLANNED.
- **Q5 seal AEAD:** AES-256-GCM, a single-use key, a zero nonce. BUILT (CLI-SGN-0044).
- **Q6 `ss` to callers:** `decaps` returns the zeroizing 32-byte `ss`; the handle is thus a decapsulation oracle and bindings never expose it to page scripts. BUILT (CLI-SGN-0043).
- **Q7 production nonces:** hedged over the 512-bit map, `Y` in the hash; BIP-340 from the OS RNG. BUILT (CLI-SGN-0046).
- **Q8 PQZ set per build:** one set per build with the run-time check `PqzSetMismatch`; a wallet serving two sets ships two builds. BUILT (T15 `12b4577a`).
- **Q9 PQZ statement assembly:** the facade wraps `pqz-ffi` `prove` and the `pqz-stmt` structs; when a client prover crate lands in `pqz-core` the facade wraps it instead; reading chain state stays with the wallet layer that reads the chain. BUILT for the wrap.
- **Q10 `slh-dsa` is a release candidate:** sign with the same pin through `slh_sign_internal`, so a later release that changes `sign` is caught by the vectors. BUILT (T3b).
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §14.
