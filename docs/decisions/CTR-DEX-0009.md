### CTR-DEX-0009 — Non-EVM settlement bound to the relayer
- old: RS5-15(non-evm) · status: current · owner: no · date: 2026-10-07 · normative: contracts/dex.md#CTR-DEX-0009 · superseded-by: —

**Why.** Non-EVM settlement is bound to the relayer, so a third party cannot front-run a matched pair.
**Cost if wrong.** Unbound settlement lets copycats steal relayer fees.
**Source.** `history/specs/2026-10-03-dex-design.md:438`
