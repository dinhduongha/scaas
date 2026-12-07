### CLI-PQV-0005 — PqVault clients: no decryption oracle, RPC lists and rollback, honest limits told, files off chain
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/pqvault-core.md#CLI-PQV-0005 · superseded-by: —

**Rule.** Owner 2026-11-17, V5 and V7, with ARCH-POS-0013 and ARCH-POS-0015: nothing sent depends on whether a version or a passphrase check opened; reads through an RPC list keeping the highest version seen; the user is told that a removed member keeps what it read (with the list of secrets to change) and that deleted bytes stay; files off chain with key and hashes in an item, fetched only on the user's action.
**Why.** IND-CPA ciphertexts in public state; a lying node can hide but not forge.
**Cost if wrong.** Users who expect deletion or revocation would be misled; the UI text is the guard.
**Source.** owner 2026-11-17 (V5, V7); spec `superpowers/specs/2026-11-17-pqvault.md` §6.7, §9. Status: SPECIFIED.
