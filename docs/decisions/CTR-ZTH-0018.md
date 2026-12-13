### CTR-ZTH-0018 — Range bits n_v = n_b = 64, sound
- old: RS-NV64-1, ZL:D1, ZL:D2 · status: current · owner: yes · date: 2026-10-05 · normative: contracts/zether.md#CTR-ZTH-0018 · superseded-by: —

**Why.** Range bits `n_v = n_b = 64` are sound with the 2^54 cap; every honest value fits and no wrap-around is provable.
**Cost if wrong.** Fewer bits would reject honest balances; an unsound pair would allow minting.
**Source.** `history/specs/2026-10-03-zether-design.md:623`, `history/specs/2026-10-05-zether-limits.md:13`, `history/specs/2026-10-05-zether-limits.md:14`
