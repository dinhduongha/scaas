### CLI-UAL-0014 — The KEM key comes through the UA key's own store
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0014 · superseded-by: —

**Why.** A `kem_key` with a wallet argument accepted a handle of another wallet (Codex C-05); losing the argument makes the case inexpressible.
**Cost if wrong.** None known.
**Status.** BUILT: T7 `4629d4fa`, T12 `b62cb2b4`.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §6.1, §17; [Codex review](../research/ua-rs-sign-codex-review.md).
