### CLI-UAL-0026 — Tests that can fail (library duty 7)
- old: — · status: current · owner: no · date: 2026-11-07 · normative: clients/ua-libraries.md#CLI-UAL-0026 · superseded-by: —

**Why.** A green gate is not evidence: the 8·K queries recover `s` through the raw path as a positive control, the residual control shows the library decrypts fabricated words on purpose, and each guard has a killed mutant.
**Cost if wrong.** Mutant harnesses drift with the code; the gate's `mutant-logs` step runs `check` on every harness from T4 on.
**Status.** BUILT: T15i `ef8a04b5`, `ed92ec0b`, `8eb75c96`; T18 `999febad` (35 harnesses checked).
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §5.
