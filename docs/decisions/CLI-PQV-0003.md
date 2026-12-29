### CLI-PQV-0003 — PqVault metadata reduction; personal vaults under per-vault UAs
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/pqvault-core.md#CLI-PQV-0003 · superseded-by: —

**Rule.** Owner 2026-11-17, V8 (and PqChat's D10): nothing about an item or a vault in the clear; padding; batch writes for imports and migrations; relayed submission; a personal vault held by a per-vault UA derived from the seed.
**Why.** The sharing graph, counts, edit times and sizes are public for ever; a per-vault UA keeps a personal vault unlinked to the main UA on chain.
**Cost if wrong.** A registration per vault UA per chain (≈ 4–6 M with FN-DSA-512); the nodes a client uses can still link them (CLI-PQV-0011).
**Source.** owner 2026-11-17 (V8); spec `superpowers/specs/2026-11-17-pqvault.md` §6.1, §9. Status: SPECIFIED.
