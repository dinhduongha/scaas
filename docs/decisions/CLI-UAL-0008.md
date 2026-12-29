### CLI-UAL-0008 — Every multiplication by a secret on an arkworks curve goes through `scaas_ct::secret_mul`
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0008 · superseded-by: —

**Why.** Scalar blinding was erased by arkworks' reducing GLV path, and a wide integer panics there (Codex C-01). Owner 2026-11-05, option (c): a small shared crate, since `ua-rs` depends on `zether-prover` and neither can host it for the other. Blinding width 128 bits (owner 2026-11-05). T14b brought zether-prover's `x` paths onto it.
**Cost if wrong.** The residual is stated in the rule: blinding narrows the leak; no constant-time BLS12-381 or bn254 exists in tree.
**Status.** BUILT: T3c `b149726b`, zether-prover T14b `3b813d16`; structural test and `clippy.toml` positive control. UNAUDITED.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §12, §17; [Codex review](../research/ua-rs-sign-codex-review.md).
