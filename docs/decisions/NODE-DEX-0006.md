### NODE-DEX-0006 — OOG ERC-1271 orders are never restored
- old: RS5-14(node) · status: current · owner: no · date: 2026-10-07 · normative: node/dex-venue.md#NODE-DEX-0006 · superseded-by: —

**Why.** An ERC-1271 check that ran out of gas cannot be proven valid again; restoring it would loop failures.
**Source.** [history/specs/2026-10-03-dex-design.md](../history/specs/2026-10-03-dex-design.md) line 431.
