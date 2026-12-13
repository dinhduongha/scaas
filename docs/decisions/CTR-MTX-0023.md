### CTR-MTX-0023 — The typed path: MetaTransfer through mtxExecuteTransfer
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/metatx.md#CTR-MTX-0023 · superseded-by: —

**Why.** A token transfer is a special case of a meta-transaction (owner); keeping it as a typed struct (`to`, `value`, `entryRef`) lets outside wallets show "send value to to" instead of opaque `data` (owner G1 (b)), and `mtxExecuteTransfer` takes the struct as given so a payment can use a client-chosen lane (owner G6).
**Cost if wrong.** Without the typed struct a transfer would be hex in every outside wallet; without the struct entry a payment could use only `payLane`.
**Source.** `history/specs/2026-10-08-metatx-generic-call-design.md` §2 G1, G6, §3 GC-1, GC-4, GC-5.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R4; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): the typed transfer path is `mtxExecuteTransfer(MetaTxLib.UAMetaTransfer t, IUARegistry.UASig auth)`, for native and derived ids; the steps stay, step 3 becomes the UA receiver rule (a derived `to` registered and SIGNING); a merged path emits the `UA…` events only (R18).
