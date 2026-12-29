### NET-SUI-0012 — Lane prune with on-chain horizon
- old: RS7-11 · status: current · owner: no · date: 2026-10-07 · normative: networks/sui.md#NET-SUI-0012 · superseded-by: —

**Why.** As built there is no `prune` in `smartcontracts/move/sui/sources`; every lane is one dynamic field (`meta.move:285-287`) whose storage fee the lane pays and never recovers. SPECIFIED. Move tests: prune before the horizon aborts; after it deletes and rebates; `valid_until` beyond the horizon is refused.
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 295.
