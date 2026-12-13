### CTR-AS-0013 — ExchangeOffer exact multiples and protected obligations; TradeOrder leg
- old: R212 · status: current · owner: no · date: 2026-10-08 · normative: contracts/asset-suite.md#CTR-AS-0013 · superseded-by: —

**Why.** `ExchangeOffer` uses exact multiples and protects outstanding obligations, so a migration never strands value; its gasless leg is a `TradeOrder` it pulls as `dex` (the trade op it used is gone).
**Cost if wrong.** Inexact ratios leave dust and disputes.
**Source.** `history/specs/2026-10-06-asset-suite-design.md:167`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-7b, MG-8.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R34; status: SPECIFIED, `ExchangeOffer` is not in `src`): the leg is a `UATradeOrder` + `UASig` through the merged `mtxTrade(UATradeOrder, UASig, TradeFill)`.
