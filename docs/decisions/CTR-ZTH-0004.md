### CTR-ZTH-0004 — shieldScale is raw units per shielded unit
- old: RS2-3, UD:§2 · status: current · owner: yes · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0004 · superseded-by: —

**Why.** `shieldScale` is raw underlying units per shielded unit, a single integer that keeps the 2^54 bound meaningful for any decimals; `fund` now draws `amount · shieldScale` raw units of the public balance instead of pulling the underlying. The bound exists because the amount is exponential ElGamal and BSGS recovers it in `O(sqrt(b))`; 2^44 is the last BSGS table size that fits a phone. Raising `shieldScale` is cheaper than buying bits and costs only granularity.
**Cost if wrong.** Scaling by decimals inside the circuit would add rounding paths.
**Source.** `history/specs/2026-10-03-zether-design.md:588`, `research/_USER-DECISIONS.md:49`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-7b.
