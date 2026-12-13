### CTR-DEX-0011 — DEX fee rounds up, once per order per settlement
- old: RS5-21 · status: current · owner: no · date: 2026-10-08 · normative: contracts/dex.md#CTR-DEX-0011 · superseded-by: —

**Why.** `dexFee = ceil(receiveFill · fee / 10⁶)` on the order's aggregate received amount in a settlement, so many small fills cannot evade the fee by rounding and the token's `FeeAboveSigned` bound holds for a taker filled by several makers.
**Cost if wrong.** Round-down lets dust fills trade fee-free; per-maker ceilings could exceed the signed bound.
**Source.** `history/specs/2026-10-03-dex-design.md:455`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-8.3.
