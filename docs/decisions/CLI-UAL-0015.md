### CLI-UAL-0015 — EIP-2333 UA kinds have index 0 only
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0015 · superseded-by: —

**Why.** The paths have no index level, so two indices aliased one key (Codex C-06). An index level is a change of the derivation rule in signers-clientkeys first, with regenerated vectors, never a Rust-only change.
**Cost if wrong.** Several keys of such a kind take several `account` values.
**Status.** BUILT: clientkeys T1a `1aabd765`, `ua-rs` T2 `b3e051a5`.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §4; [Codex review](../research/ua-rs-sign-codex-review.md).
