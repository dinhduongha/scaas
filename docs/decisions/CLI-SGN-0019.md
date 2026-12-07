### CLI-SGN-0019 — Vault storage, precedence and migration
- old: R257 · status: current · owner: no · date: 2026-10-06 · normative: clients/signers-clientkeys.md#CLI-SGN-0019 · superseded-by: —

**Rule.** Vault storage, precedence and migration.
**Why.** No rollback to a stale weaker blob, no silently created new seed, and no second 128 MiB KDF run.
**Cost if wrong.** One more migration path in the portal signer code.
**Source.** [history/specs/2026-10-06-signers-followups.md](../history/specs/2026-10-06-signers-followups.md) line 153.
