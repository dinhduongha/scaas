### CLI-PQV-0006 — Only a PQ-rooted 24-word seed owns a PqVault; classical-rooted seed sets are refused by name
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/pqvault-core.md#CLI-PQV-0006 · superseded-by: —

**Rule.** Owner 2026-11-17, point 1, put into the spec as proposed: only a PQ-rooted 24-word (256-bit) seed may own a pqvault; `pqvault-core` and the SDK refuse a classical-rooted seed set (the EOA-signature root and the private-key root of the SDK key research, and their BIP-85 children), a phrase below 24 words and an imported raw key, with `SeedNotPqRooted`, before any other work; the vault UA, a per-vault UA included, derives from such a seed.
**Why.** Vault ciphertexts are public for ever; a classical root falls to a quantum attacker and with it every vault.
**Cost if wrong.** Users of a classical-rooted set must make a 24-word set and migrate before using PqVault; nothing on chain can check another member's seed, so a shared vault is only as quantum-safe as its weakest member's seed.
**Source.** owner 2026-11-17 (points 1 and 2 put into the spec as proposed; relayed by the coordinator); spec `superpowers/specs/2026-11-17-pqvault.md` §3, §6.1. Status: SPECIFIED.

Change (owner 2026-11-17, ruling N2; status: SPECIFIED): the refusal is `pqvault-core`'s alone, from the seed set's `class` and warnings that the SDK reports from its authenticated index; the SDK refuses nothing for PqVault, since it knows nothing about it.
