### CTR-UA-0008 — Rogue-key defence chosen per aggregate kind
- old: R296, UA:Q3 · status: current · owner: yes · date: 2026-10-07 · normative: contracts/accounts.md#CTR-UA-0008 · superseded-by: —

**Why.** Each aggregate kind uses its native rogue-key defence, checked on chain: per-member PoP for `msig`, KeyAgg for MuSig2, DKG PoKs for FROST.
**Cost if wrong.** Off-chain facts (share distribution, distinct parties) stay attestation-only and must be shown as such.
**Source.** `history/specs/2026-10-06-universal-account-design.md:148`, `history/specs/2026-10-06-universal-account-design.md:1391`
