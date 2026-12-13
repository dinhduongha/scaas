### CTR-MTX-0003 — Random entryRef; pay lane derived from it
- old: R9(lane) · status: current · owner: no · date: 2026-10-03 · normative: contracts/metatx.md#CTR-MTX-0003 · superseded-by: —

**Why.** A random `entryRef` cannot be guessed or front-run, and deriving the pay lane from it lets the contract enforce pay-once without a request registry.
**Cost if wrong.** Sequential references leak volumes and allow pre-emptive lane exhaustion.
**Source.** `history/specs/2026-10-03-blockchain-payments-design.md:692`
Change (2026-10-27): **review C5-9, no gas run (controller ruling, owner may override)**: the metatx.md §8 Amsterdam figures (lane first write about 98 k, `mtxPay` 181,810, CTR-MTX-0027 estimate about +200-230 k) are the existing `AMS_*` constants of `MetaTxGasV2.t.sol`, not a new measurement; a fresh gas run needs the owner to stop other heavy sessions. The pre-Amsterdam table stays, marked as such. Cost until a re-measure: the CTR-MTX-0027 estimate is an estimate. Status: **done** as documentation (review2 T8).
Change (2026-11-10, ua-mtx-merge T19; pay-meta-tax spec §10; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): owner O3, O11 (T37 `3740b85e`): a pay entry's `entryRef` is always the `PayMeta` commitment `metaPayId(meta)` (its salt random), never a bare random value; the lane is a client convention and one `entryRef` takes several payments ([CTR-MTX-0031](../contracts/metatx.md#CTR-MTX-0031)); "each request payable at most once" and "issue one request per instalment" are withdrawn.
