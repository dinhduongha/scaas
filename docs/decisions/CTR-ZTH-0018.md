### CTR-ZTH-0018 — Range bits n_v = n_b = 64, sound
- old: RS-NV64-1, ZL:D1, ZL:D2 · status: current · owner: yes · date: 2026-10-05 · normative: contracts/zether.md#CTR-ZTH-0018 · superseded-by: —

**Why.** Range bits `n_v = n_b = 64` are sound with the 2^54 cap; every honest value fits and no wrap-around is provable.
**Cost if wrong.** Fewer bits would reject honest balances; an unsound pair would allow minting.
**Source.** `history/specs/2026-10-03-zether-design.md:623`, `history/specs/2026-10-05-zether-limits.md:13`, `history/specs/2026-10-05-zether-limits.md:14`

Change (owner 2026-12-22; status: SPECIFIED, nothing built): **128-bit range proofs exist, for the bound differences
of a taxed payment only.** `n_v = n_b = 64` stand for every leg amount and every remaining balance, and "`n_b = 128` is
not planned" stands for them. The percentage bounds of a taxed confidential payment are range proofs on differences
that reach about `2^74` honestly, so they are proven at `n = 128` (at 64 in the exact mode, where they stay below
`10^6`): `G_0 … G_127` and `H_0 … H_127`, of which the built 64 of each are the first, and seven inner-product rounds. This entry's argument
extends: a ranged value below `2^128` and an integer of magnitude below `2^86` that agree modulo `r > 2^254` are
equal. Rule: [CTR-ZTH-0054](CTR-ZTH-0054.md); spec
[ZTX-0013](../superpowers/specs/2026-12-22-zether-taxed-payment.md#ZTX-0013),
[ZTX-0015](../superpowers/specs/2026-12-22-zether-taxed-payment.md#ZTX-0015).
