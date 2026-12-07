### CLI-PQV-0007 — The PqVault passphrase: optional, on by default, combined with the KEM-unwrapped key; never stored
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/pqvault-core.md#CLI-PQV-0007 · superseded-by: —

**Rule.** Owner 2026-11-17, point 2, put into the spec as proposed (changing V9): a vault passphrase is an option, on by default; the key that opens items combines the KEM-unwrapped epoch key with `Argon2id(passphrase, salt)`, the salt per vault, random, in the vault's record with its parameter set's version; a stolen seed alone opens nothing, a stolen passphrase alone opens nothing; changing the passphrase re-encrypts no item; the passphrase is never stored or sent; a wrong one is detected by an AEAD check before any item is opened; forgetting it loses the vault (the UI warns); the per-vault choice is a flag in state with no value and no hint; honest limit: versions written before a change stay under the old passphrase on chain. The mechanics are controller calls (CLI-PQV-0010).
**Why.** A stolen seed alone must open nothing whose ciphertext is public for ever.
**Cost if wrong.** A seed thief can still guess the passphrase offline; a forgotten passphrase is unrecoverable.
**Source.** owner 2026-11-17 (points 1 and 2 put into the spec as proposed; relayed by the coordinator); spec `superpowers/specs/2026-11-17-pqvault.md` §3, §6.5. Status: SPECIFIED.


Change (controller call, owner: no, 2026-11-21, the Fable code review of V1-V8 F4; status: BUILT in clientkeys and the `ua-rs`
reproducer on `pqvault-v`, UNAUDITED): the passphrase's bytes are RFC 8265's OpaqueString of the text typed (non-ASCII spaces to
U+0020, Unicode NFC, UTF-8; empty or a control character refused), applied before Argon2id; vector rows in NFC and NFD give one
`P_k`. **Why.** Without one Unicode form the same passphrase typed on a composing and on a decomposing platform gives two keys,
and a user who forgot nothing loses the vault. **Cost if wrong.** Changing the bytes later is a new `passKdf` id.
