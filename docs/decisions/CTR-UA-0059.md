### CTR-UA-0059 — Every signature-authenticated write is authenticated by the generation that holds the signer's record
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0059 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0059).) A single-key signer by `holderOf(ua)`, each derived `msig` member by `holderOf(member)`, directly; the `write` flag defaults to the write side, only the three consumer entries pass `false`; a verify-only verifier authenticates no write. `register*` and `cacheExpandedKey` of a verify-only kind revert `UAVerifyOnly(kind)`; the PQZ holder bound counts the consumer path's fallback worst against `txGasCap`; views `verifyOnly`, `kindHome`; a client offers a kind only where `kindHome(kind) == registry`.
**Status.** BUILT on EVM: `2bbe3380d`, `0a78d4d64`, `0812a0467`. UNAUDITED.
**Why.** A forgery accepted by a verify-only verifier then changes no registry state in any generation: no record, `msig` or key attachment can be altered through it.
**Cost if wrong.** Writes pay the holder's path (the treasury `{mldsa65 ×3} t=2` ≈ 12.3 M per `updateMsig` or PQZ key write [estimate]); on a chain without an ML-DSA precompile an `msig` with two ML-DSA members cannot hold a PQZ key (owner M2, a stated limit).
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (R2, W1, R8 Q4, M2).
