### CTR-DEX-0007 — MetaTxDex kept as unrouted legacy
- old: RS5-7 · status: superseded · owner: no · date: 2026-10-08 · normative: — · superseded-by: CTR-DEX-0016, CTR-DEX-0001

**What it said.** `MetaTxDex` stayed deployed as an unrouted legacy two-leg settlement over `trade` op legs.
**Why.** The trade op is gone with the op dispatch; `SCaaSDex.mtxSettle` covers its fill-or-kill case, so `MetaTxDex` is deleted.
**Source.** `history/specs/2026-10-03-dex-design.md:409`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-8.4, §7 (CTR-DEX-0007 row).
