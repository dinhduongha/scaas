### CTR-UA-0017 — Verify through registry; large keys stored once
- old: R306 · status: current · owner: no · date: 2026-10-07 · normative: contracts/accounts.md#CTR-UA-0017 · superseded-by: —

**Why.** The registry does lookup and check in one call; small keys travel in calldata, large keys (PQ, MuSig2/FROST group keys) are stored once.
**Cost if wrong.** No token-side cache in v1: one cold call (~2.6 k) per check.
**Source.** `history/specs/2026-10-06-universal-account-design.md:229`

Change (2026-10-20): controller proposal (owner may override) — UA-6 (U1, U6): the optional PQZ key of a PQ signer is stored as a separate SSTORE2 pointer beside the record (returned by `recordOf`), not as `keyPtr`; the `Record` keeps one slot; `keyOf(ua)` keeps returning the signer's own stored key (ML-DSA `pk`, Zether `Y`, …). Zether `Y` is stored so that `keyOf` serves storage-only recovery and its signed writes carry only the signature. Status: proposal; built in UA-6 (branch `ua6`, commits 9c2cbc5c, 8889a21b, a01ed25e).
