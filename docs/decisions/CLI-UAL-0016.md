### CLI-UAL-0016 — A WebAuthn assertion is built against the requested challenge and verified before return
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0016 · superseded-by: —

**Why.** The challenge inside the untrusted JSON cannot be the reference (Codex C-07); a layout a generic JSON parser accepts but the chains refuse must be refused here.
**Cost if wrong.** None known.
**Status.** BUILT: clientkeys T1a `1aabd765`, `ua-rs` T6 `303f6114`; the non-UTF-8 parity row T1a parity `5e502590`.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §5.6; [Codex review](../research/ua-rs-sign-codex-review.md).
