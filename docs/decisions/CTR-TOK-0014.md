### CTR-TOK-0014 — Gasless wrap through permit is planned only
- old: R149 · status: superseded · owner: no · date: 2026-10-08 · normative: — · superseded-by: CTR-TOK-0020, CTR-MTX-0019

**What it said.** A gasless wrap through an EIP-2612/Permit2 op was planned only.
**Why.** Gasless wrap is now `mtxExecute(wrap)` under an allowance on an outside underlying (CTR-MTX-0019) or `mtxWrap` by signature for a SCaaS underlying (CTR-TOK-0020); no permit op is needed.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:184`; `history/specs/2026-10-07-metatx-generic.md` §7 (CTR-TOK-0014 row).
