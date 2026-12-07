### CLI-PQV-0008 — PqVault migration to a new seed, and the UNAUDITED label until the audit
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/pqvault-core.md#CLI-PQV-0008 · superseded-by: —

**Rule.** Controller calls VC12 and VC14 (points 3 and 5 of the 2026-11-17 comparison, relayed by the coordinator, not owner rulings): a migration tool copies the latest version of every live item to vaults under a new seed and tombstones the old items, stating that the old ciphertexts stay on chain and every secret must be changed at its service; until the audit round that covers the contract, `pqvault-core` and the `ua-rs` paths it uses, with its reviewers named, the app labels PqVault UNAUDITED and test data only. Open: O9 (whether an outside firm is a condition) in the spec §14.
**Why.** The only remedy for a seed compromise is a new seed and new secrets; everything here is UNAUDITED.
**Cost if wrong.** A migration costs a batch per ≈ 33–35 items; the label holds users back until the audit.
**Source.** controller, 2026-11-17; Fable review F14; spec `superpowers/specs/2026-11-17-pqvault.md` §7, §9. Status: SPECIFIED.
