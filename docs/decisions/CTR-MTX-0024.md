### CTR-MTX-0024 — mtxBatchTransfer beside mtxBatch
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/metatx.md#CTR-MTX-0024 · superseded-by: —

**Why.** With transfers in their own struct, `mtxBatch(MetaTransaction[])` can no longer carry the payments the node batches; a typed batch keeps that saving (owner G5 1a) under the same atomic rules, and a batch never mixes the two structs.
**Cost if wrong.** Payments could no longer be batched, or one batch function would have to decode two structs.
**Source.** `history/specs/2026-10-08-metatx-generic-call-design.md` §2 G5, §3 GC-5.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R4; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): `mtxBatchTransfer(MetaTxLib.UAMetaTransfer[] ts, IUARegistry.UASig[] auths)`, the steps of [CTR-MTX-0023](../contracts/metatx.md#CTR-MTX-0023) over `UAMetaTransfer`.
