### CTR-DEX-0002 — Cancel signatures never expire; per token and per DEX
- old: RS5-10 · status: current · owner: no · date: 2026-10-08 · normative: contracts/dex.md#CTR-DEX-0002 · superseded-by: —

**Why.** Cancel signatures (`CancelOrder`, `InvalidateNonces`) never expire, so a cancellation cannot lapse before the order does; they now live on each sell token (`mtxCancelOrder`, `mtxInvalidateNonces` per order lane) and on the DEX for outside-token orders.
**Cost if wrong.** An expiring cancel could resurrect an order the signer withdrew.
**Source.** `history/specs/2026-10-03-dex-design.md:119`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-8.2, MG-8.4.
Change (2026-11-02, typed-signing CD; controller calls, owner may override, TS-D19; status: documented; built in typed-signing C6; the `main` merge commit is added when it lands): nested cancels `CancelOrder(TradeOrder order)`, `CancelUAOrder`, `CancelWrapOrder`, `CancelUAWrapOrder`, `CancelDexOrder(DexOrder order)`; the `pulled` key stays the order digest; the cancel carries no deadline of its own (controller call, `op.validUntil` of the job stands alone).
