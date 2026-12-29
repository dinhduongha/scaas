### CTR-ZTH-0015 — Verifier forwards gas to precompiles; simulate first
- old: RS2-16 · status: current · owner: no · date: 2026-10-03 · normative: contracts/zether.md#CTR-ZTH-0015 · superseded-by: —

**Why.** The verifier forwards `gas()` to the precompiles and clients simulate first, so a precompile repricing does not silently fail proofs.
**Cost if wrong.** Pinned gas stipends break when precompile prices change.
**Source.** `history/specs/2026-10-03-zether-design.md:609`
