### CLI-UAL-0042 — pqz-core `hazmat`, defence in depth, with a full-gate waiver
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0042 · superseded-by: —

**Why.** Owner decision Q3, 2026-11-06: it lands with the next pqz-core change; the four-set full gate is waived for this `cfg`-only change and replaced by a build at all four sets plus `kat`. No transcript, relation or byte change.
**Cost if wrong.** The name follows the RustCrypto convention and is not a boundary; `ua-rs` enables it for its private decrypt path.
**Status.** PLANNED: T15h, not built. `check_test_features.py` already lists `scaas-node` and `pqz-core/ffi/wasm`.
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.8, §7; [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) T15h.
