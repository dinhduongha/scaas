### CLI-UAL-0013 — The EIP-712 hasher is faithful; the canonical step belongs to checked SCaaS records
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0013 · superseded-by: —

**Why.** A generic canonical step rewrote arbitrary messages (Codex C-04). An allow-list of `(domain, primaryType)` alone would still sign a drain, so the `check*` ports are the gate (F-26, MD-9). Refuse, never zero, on the checked path: owner 2026-11-05.
**Cost if wrong.** A check clientkeys adds later is ported with its rows.
**Status.** BUILT: clientkeys T1a `1aabd765`, `ua-rs` T4 `d423f3ca`; `typed_ops.json` 112 structs, 24 policy rows.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §5.3, §5.4; [Codex review](../research/ua-rs-sign-codex-review.md).
