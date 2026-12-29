### CLI-UAL-0024 — A Zether balance hint is the holder's sealed box (library duty 5)
- old: — · status: current · owner: no · date: 2026-11-07 · normative: clients/ua-libraries.md#CLI-UAL-0024 · superseded-by: —

**Why.** A plain number made `checkBalance` a balance-equality test on the real `acc` (Claude self-review, Fable P3-1); no one without the key can make a box that opens, so the rule is code, not a caller's duty. Zether only; PQZ has no such hint.
**Cost if wrong.** Fabricated words with the holder's real box are still a balance-equality test (ARCH-POS-0013 binds the app).
**Status.** BUILT: spec `8e3801a0`, code T15l `485130e1`; supersedes T14b's optional plaintext `balance`.
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.7.
