### CTR-ACC-0001 — SmartKeyAccount clones; salt binds key and guardian
- old: RS4-1 · status: current · owner: no · date: 2026-10-03 · normative: contracts/accounts.md#CTR-ACC-0001 · superseded-by: —

**Why.** Counterfactual clones with a salt binding the first key and the guardian give a predictable address that nobody else can claim.
**Cost if wrong.** A salt of the key alone would let anyone deploy the account with a hostile guardian.
**Source.** `history/plans/2026-10-03-r3-passkey-seed.md:11`
