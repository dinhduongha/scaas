### CTR-PQV-0007 — Every member of a `PqVault` vault's current epoch writes items
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0007 · superseded-by: —

**Rule.** Owner 2026-11-17, V4: every member of the current epoch writes (creates and edits any item of the vault). The home enforces "current" by refusing an epoch with a complete child (`PqVaultEpochTaken`).
**Why.** A family or a team shares one vault without per-item rights.
**Cost if wrong.** No read-only member in v1; read access is cryptographic, so a read-only role could only ever be about writes.
**Source.** owner 2026-11-17 (V4); spec `superpowers/specs/2026-11-17-pqvault.md` §5.6. Status: SPECIFIED.
