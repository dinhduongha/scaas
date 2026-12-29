### CTR-ZTH-0011 — fund and rollOver direct; transfer/burn enveloped
- old: RS2-12 · status: superseded · owner: no · date: 2026-10-08 · normative: — · superseded-by: CTR-ZTH-0034

**What it said.** `fund` and `rollOver*` were direct calls; only transfer and burn travelled in envelopes.
**Why.** `fund`, public `wrap`/`unwrap`, transfer and burn all run through `mtxExecute` (CTR-ZTH-0034); the signed rollover functions carry their own signature.
**Source.** `history/specs/2026-10-03-zether-design.md:601`; `history/specs/2026-10-07-metatx-generic.md` §7 (CTR-ZTH-0011 row).
