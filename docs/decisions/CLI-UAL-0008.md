### CLI-UAL-0008 — Every multiplication by a secret on an arkworks curve goes through `scaas_ct::secret_mul`
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0008 · superseded-by: —

**Why.** Scalar blinding was erased by arkworks' reducing GLV path, and a wide integer panics there (Codex C-01). Owner 2026-11-05, option (c): a small shared crate, since `ua-rs` depends on `zether-prover` and neither can host it for the other. Blinding width 128 bits (owner 2026-11-05). T14b brought zether-prover's `x` paths onto it.
**Cost if wrong.** The residual is stated in the rule: blinding narrows the leak; no constant-time BLS12-381 or bn254 exists in tree.
**Status.** BUILT: T3c `b149726b`, zether-prover T14b `3b813d16`; structural test and `clippy.toml` positive control. UNAUDITED.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §12, §17; [Codex review](../research/ua-rs-sign-codex-review.md).
Change (owner 2026-12-02, core L0 review 2026-12-02; the review table and work order approved by the owner 2026-12-02; Fable D-1): the residual's wording is corrected: a timing leak of a fixed-base nonce multiplication over `x` (`[k_x]G` in the Σ-protocols, the disclosure's `A1 = [k]G`) can reveal `x`, since `z_x = k_x + c·x` is public and partial leaks over many proofs form a hidden-number problem; only a leak of a per-transfer secret is limited to that transfer's amounts. The risk stays accepted with this wording.
