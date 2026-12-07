### CLI-UAL-0011 — A container's sender is expected, never self-declared
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0011 · superseded-by: —

**Why.** A valid signature proves only that some registered UA sealed it (Codex C-03). A derived UA id is the hash of its key, so the opener recomputes it and needs no trust in the carrier. An `msig` id binds its structure, not its members' consent, so the signers must be accepted (owner 2026-11-05).
**Cost if wrong.** A caller who supplies a wrong anchor refuses a good container; it never accepts a bad one.
**Status.** BUILT: clientkeys T1b `f770b6b6`, `ua-rs` T8 `1da36807`, T9 `6e092199`.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §6.3, §17; [Codex review](../research/ua-rs-sign-codex-review.md).
