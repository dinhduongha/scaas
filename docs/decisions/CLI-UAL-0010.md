### CLI-UAL-0010 — Memory protection covers the arena, not the object graph
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0010 · superseded-by: —

**Why.** `mlock` and `MADV_DONTDUMP` apply to address ranges, so locking the `Wallet` allocation misses the handles and buffers (Codex C-09). `mlock` on by default: owner 2026-11-06.
**Cost if wrong.** Best effort: the coverage gaps are listed in the rule.
**Status.** BUILT: T2 `b3e051a5`, T10 `b2c56d53`, default `af4d1f57`.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §8.2; [Codex review](../research/ua-rs-sign-codex-review.md).
