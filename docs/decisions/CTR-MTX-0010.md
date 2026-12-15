### CTR-MTX-0010 — mtxPay payId is entryRef, lane on chain
- old: R139 · status: current · owner: yes · date: 2026-10-08 · normative: contracts/metatx.md#CTR-MTX-0010 · superseded-by: —

**Why.** `payId` is the payment reference and the lane is derived on chain, so a client cannot mislabel the lane; `cancelNonce` replaces `cancelMetaNonce` in the per-path caveat.
**Cost if wrong.** Client-chosen lanes would break pay-once.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:124`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-3.
Change (2026-10-08): a payment on a client-chosen lane uses `mtxExecuteTransfer` (owner G6); the generic `pay` shape is gone. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §2 G6, §3 GC-5.
Change (2026-11-10, ua-mtx-merge T19; pay-meta-tax spec §10; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): owner O3 (T37 `3740b85e`): the token derives no lane from `payId`; `payLane` stays a pure view, a client convention ("a client convention, not enforced"); reconcilers add the amounts of one key ([CTR-MTX-0031](../contracts/metatx.md#CTR-MTX-0031)).

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; contract unchanged). SCaaS's clients sign a `pay-request`
payment on `payLane(entryRef)` at the lane's current nonce, so one request may be paid several times, one confirmation
each ([CLI-SGN-0005](CLI-SGN-0005.md)).
