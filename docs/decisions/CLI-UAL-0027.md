### CLI-UAL-0027 — `ua-rs` contains no light client and no chain-state verifier
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0027 · superseded-by: —

**Why.** Owner ruling 2026-11-06, on the question of where the chain-state check lives: the layer that reads the chain makes it (ARCH-POS-0013, `ua-mtx-merge` `92e589d1`). Plan tasks T15d and T15f were dropped. A proof path may come later; the requests are shaped so that nothing here blocks it.
**Cost if wrong.** The library alone cannot tell chain state from forged words; stated plainly in CLI-UAL-0030.
**Status.** BUILT as a property of the library. The client side of the proof path (C-PP-1 to C-PP-10 there) is PLANNED.
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §3, §4.13, §7; proof path, client side: spec `2026-11-06-pqz-proof-path.md` §13.3 on `ua-mtx-merge`.
