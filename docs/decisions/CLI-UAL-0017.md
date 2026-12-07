### CLI-UAL-0017 — The signature role is set inside `ua-rs`
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0017 · superseded-by: —

**Why.** `ua_msg` alone does not carry the BLS SIG or POP domain (Codex C-08).
**Cost if wrong.** Group registration PoPs are their own builder, not an ordinary request.
**Status.** BUILT: T3a `82fbac3f`, T3c `b149726b`, T16 `bbe8803a`.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §9.4; [Codex review](../research/ua-rs-sign-codex-review.md).
