### CTR-PQV-0005 — Every accepted `PqVault` record is kept in full in state in SSTORE2 blobs, group records with their full `UASig`; events only notify
- old: — · status: current · owner: no · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0005 · superseded-by: —

**Rule.** Controller calls under the never-lose-ciphertext rule (VC4, VC15): vault, epoch and remove records `abi.encode(record, sig)` with the full `UASig`; version 1 `abi.encode(item, sigHash, batchId)`, an edit `abi.encode(edit, sigHash)`, a batch header `abi.encode(vaultId, epochId, author, nonce, itemIds, sigHash)`; chained blobs beyond the chain's code-size limit; only the item, edit and batch events carry a signature; no event carries a ciphertext.
**Why.** State does not expire, logs and history do; a blob costs about half the state gas of plain slots above ~120 B; the full `UASig` of the rare group records lets a client verify the epoch chain from state, so a lying node cannot forge an epoch (Fable review F4).
**Cost if wrong.** State gas for every byte (a password item ≈ 1.26–1.46 M state new); the group records' signatures add ≈ 1.1 M (FN-DSA-512) to ≈ 5.1 M (ML-DSA-65) state each.
**Source.** controller, 2026-11-17, and the Fable review of the same day (F4); spec `superpowers/specs/2026-11-17-pqvault.md` §5.4, §5.10, §6.9. Status: SPECIFIED.
