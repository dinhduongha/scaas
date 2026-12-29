### CTR-ACC-0003 — Guardian recovery adds a key after two days
- old: RS4-4 · status: current · owner: no · date: 2026-10-03 · normative: contracts/accounts.md#CTR-ACC-0003 · superseded-by: —

**Why.** Guardian recovery adds a key after a two-day delay that any existing key can cancel, so a lost device is recoverable and a rogue guardian is visible.
**Cost if wrong.** An instant recovery would let a compromised guardian take the account.
**Source.** `history/plans/2026-10-03-r3-passkey-seed.md:23`
