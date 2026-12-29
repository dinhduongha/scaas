### CTR-PQV-0008 — `PqVault` items keep every version; an edit by any member is `count + 1`; the refusal is the conflict signal
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0008 · superseded-by: —

**Rule.** Owner 2026-11-17, V1 and V4: `createItem` stores version 1, `editItem` stores `count + 1` only (`PqVaultVersion(expected, got)`), any member of the vault may edit, the latest is read from state, nothing is removed (a delete is a tombstone version).
**Why.** Two devices editing at once: the contract keeps the first, the other merges and retries; nothing is overwritten.
**Cost if wrong.** Every edit is a new state write for ever (≈ 1.17 M state per password edit).
**Source.** owner 2026-11-17 (V1, V4); spec `superpowers/specs/2026-11-17-pqvault.md` §5.7. Status: SPECIFIED.
