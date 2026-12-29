### CTR-DEX-0004 — IOC closed on chain at its single pull
- old: RS5-3 · status: current · owner: no · date: 2026-10-08 · normative: contracts/dex.md#CTR-DEX-0004 · superseded-by: —

**Why.** An IOC order is pulled once and `pulled[h] = amount` at that pull, so its remainder cannot fill later; Path B implies IOC.
**Cost if wrong.** A dangling IOC remainder could fill at a stale price.
**Source.** `history/specs/2026-10-03-dex-design.md:402`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-8.2.
