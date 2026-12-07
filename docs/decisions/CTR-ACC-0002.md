### CTR-ACC-0002 — Signature is keyIndex, Merkle proof, sig
- old: RS4-3 · status: current · owner: no · date: 2026-10-03 · normative: contracts/accounts.md#CTR-ACC-0002 · superseded-by: —

**Why.** One signature encoding `(keyIndex, proof, sig)` covers single operations and Merkle batches for both key types.
**Cost if wrong.** Two encodings would double the parsing and test surface.
**Source.** `history/plans/2026-10-03-r3-passkey-seed.md:19`
