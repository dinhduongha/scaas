### CLI-UAL-0007 — The external-key interface is fixed and tested; device implementations are phase 2
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0007 · superseded-by: —

**Why.** Ruling 8 of CLI-UAL-0050 and MD-13: phase 2 adds an implementation and one constructor and changes no signature.
**Cost if wrong.** A change of `ScaasUaExternalSigner` or of `external_key_new` means ABI 7 in every binding.
**Status.** Interface BUILT: T3a `82fbac3f`, T16 `bbe8803a` (C: `KIND_UNAVAILABLE` in every build, bit `external` clear). Device implementations PLANNED; no device exists to test them on yet.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §9.4; [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) MD-13, T16.
