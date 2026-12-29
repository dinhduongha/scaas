### CTR-ACC-0004 — Authenticator signCount is not checked
- old: RS4-5 · status: current · owner: no · date: 2026-10-03 · normative: contracts/accounts.md#CTR-ACC-0004 · superseded-by: —

**Why.** Synced passkeys report a zero or non-monotonic signCount; checking it would lock out legitimate users.
**Cost if wrong.** A cloned authenticator is not detected by the counter; the account relies on device security instead.
**Source.** `history/plans/2026-10-03-r3-passkey-seed.md:27`
