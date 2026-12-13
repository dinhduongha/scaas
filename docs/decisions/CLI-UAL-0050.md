<a id="CLI-UAL-0050"></a>
### CLI-UAL-0050 — Owner rulings of the signer work, 2026-11-05
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: decisions/CLI-UAL-0050.md#CLI-UAL-0050 · superseded-by: —

**Rule.** Each as the owner stated it; status beside it.
1. `ua-rs` is the only signer; client cores and wallet modules sign through it, neither depends on the other; apps reach it through `ua-c`, `ua-cxx`, `ua-qt`, `ua-dart-frb`, and `ua-py`, `ua-go`, `ua-cs` over the C ABI. BUILT (CLI-UAL-0001; bindings T13a to T13f).
2. Scope: derivation exactly as clientkeys; single-key signing for every kind; `UASig` and the `msig` minimal form; EIP-712 records; the group signers stay; the UA KEM key and its combiner; AEAD and HKDF by wrapping RustCrypto crates; a generic seal and open. A client's own key schedule, ratchet, envelope and padding stay outside. BUILT (T2 to T9).
3. Secret keys never leave `ua-rs`: zeroized, no export except an explicit backup API. BUILT (CLI-UAL-0001, T10 `b2c56d53`).
4. `ua-rs` gives clients `pqz-core`'s and `zether-prover`'s client-side crypto through the same API and ABI as a facade: no proof, transcript or statement code in `ua-rs`. BUILT (CLI-UAL-0006).
5. The facades are on by default; an app that needs neither builds with `--no-default-features`. BUILT (MD-5).
6. Fable counter-review, "follow the advice, revise the spec": every P0 and P1 applied, P2 as rules or tasks, P3 as notes. Applied (spec §16).
7. An `msig` UA has no KEM key of its own. Client side BUILT, the rest T66b (CLI-SGN-0045).
8. External keys are phase 2, the interface fixed now. Interface BUILT, devices PLANNED (CLI-UAL-0007).
9. `ua-rs` moves to Rust 1.97.1 with the repo-wide sync. BUILT (`rust-sync` `1e76710b`, merged `0e7675f2`; ARCH-POS-0012).
10. Codex security review, "fix the spec per the points": every confirmed finding applied. Applied (spec §17; CLI-UAL-0008 to CLI-UAL-0019).
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §1, §16, §17; [Fable review](../research/ua-rs-sign-fable-review.md); [Codex review](../research/ua-rs-sign-codex-review.md).
