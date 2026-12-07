### CLI-UAL-0019 — `rewrap_pin` is not a DEK rotation
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0019 · superseded-by: —

**Why.** It rotates the passphrase KEK and keeps the DEK (Codex C-12).
**Cost if wrong.** None known.
**Status.** BUILT: T9 `6e092199`.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §8.1, §15; [Codex review](../research/ua-rs-sign-codex-review.md).
