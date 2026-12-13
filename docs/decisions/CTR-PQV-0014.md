### CTR-PQV-0014 — `PqVault` item writes: no removed member, ciphertexts of 32 to 16,416 B, items read at home
- old: — · status: current · owner: no · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0014 · superseded-by: —

**Rule.** Controller calls (VC3, VC9, VC17): a member removed from an epoch writes no item under it (`PqVaultNotMember`); every ciphertext is 32 to 16,416 bytes (`PqVaultShape`); items and versions are read at the home instance, and a replica's version counts only when the home holds the same record and `sigHash` at the same `(itemId, version)`, as PqChat's replica rule. Open: O3 (whether a member that left may still write) in the spec §14.
**Why.** A removed member must not keep writing under an old key; without an upper bound the page bound of `latestRange` would rest on a chain's block limit (Fable F7); a replica orders nothing (Fable F6).
**Cost if wrong.** A note above 16 KiB goes off chain as a file (V7).
**Source.** controller, 2026-11-17, and the Fable review of the same day (F6, F7); spec `superpowers/specs/2026-11-17-pqvault.md` §5.6, §5.7. Status: SPECIFIED.

Change (owner 2026-11-17, on the pqvault spec §14; status: SPECIFIED): **O3 (b)**: a member that left an epoch writes no item under it either (`PqVaultNotMember`; one cold `SLOAD` of the epoch's left flag, 2,100 gas on a write of at least 1.4 M). Spec §5.6; plan V4 tests the refusal in each of the three writes.


Change (controller calls, owner: no, 2026-11-21, the Fable code review of V1-V8, P2 F6 and P3 F8-F16 and I8; status: BUILT on
`pqvault-v` unless stated, UNAUDITED). Fixed: **F6** the invariants' baselines are the handler's ghost state, with positive
controls; **F8** `sealedInfo` is 28 to 16,412 B in both records (`PqVaultShape`), the structure only (a second controller call the same day
moved the minimum back from 1,052 B: the chain does not force the client's padding policy); **F9** vector rows for a tombstone
version, the 4,096 and 16,384 B buckets, `padItem`'s 16,380 B limit, a creation nonce above 2^63 as a decimal string, an
`msig` `UASig` in a stored blob, a mode-1 epoch with the passphrase on; **F10** the node's PqVault and PqChat rows equal
`selector_audit.json`'s `SIGNED` and unsigned-write rows; **F11** the node e2e runs mode 0 too; **F12** `sealedInfo` padded to
one bucket whatever its content, so its size no longer shows a `prev` (the bucket is the owner's ruling below, which replaced
this round's 512-B controller call);
**F15** `removalAt` past the end is `PqVaultUnknown`; **F16** the native-author test's comment, a line in `mutants.py`;
**I8** the file key's wrap context in spec §6.8. Left, with the reason: **F13** (the `sealedInfo` open is not
key-committing) is `pqvault-core`'s: it maps every failure of the open (tag, padding, JSON, `shared`) to one outcome with one
behaviour (V10; ARCH-POS-0013 already says send nothing); no committing check value is added to the record. **F14** (spam makes
recovery linear) is `pqvault-core`'s: the index vault's creation nonce derived from the seed so its id is computed (V10); no
contract view is added. A mode-1 epoch with both a passphrase and `prev` has no row: `prev`'s bytes do not depend on the mode,
and mode 0 has the row.

Change (owner 2026-11-21, relayed by the coordinator: `sealedInfo` padded to 1,024 B; owner: yes; status: BUILT on `pqvault-v`,
UNAUDITED): the client pads `sealedInfo`'s plaintext to **1,024 B** as its smallest bucket, then the next power of two, at most
16,384 B (clientkeys `padInfo`, reproduced by `ua-rs`); sealed 1,052 B. It replaces the controller call of the same day that
padded to 512 B (540 B sealed, about +0.39 M). The contract keeps the structural bounds, 28 to 16,412 B (`PqVaultShape`): the
chain does not enforce the padding. Cost: about +1.18 M state gas per vault or epoch record against the 256-B bucket (768 B ×
1,530); createVault with one member 6,675,390 state gas. Spec §6.4, CLI-PQV-0009.
