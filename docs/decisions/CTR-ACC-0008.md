### CTR-ACC-0008 — Passkey subjects, Merkle batch, account key lifecycle
- old: R31(account) · status: current · owner: yes · date: 2026-10-07 · normative: contracts/accounts.md#CTR-ACC-0008 · superseded-by: —

**Why.** Retail subjects use passkeys they already have; Merkle batching gives one biometric prompt for many lines; one grammar and check order apply in every family.
**Cost if wrong.** Per-family WebAuthn checks drift, and one lax family (suffix origin, crossOrigin) becomes the phishing target.
**Source.** `history/specs/2026-10-03-blockchain-round3-design.md:519`
