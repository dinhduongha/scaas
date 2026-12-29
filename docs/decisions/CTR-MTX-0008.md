### CTR-MTX-0008 — Fee never goes to the payee
- old: R132 · status: current · owner: yes · date: 2026-10-08 · normative: contracts/metatx.md#CTR-MTX-0008 · superseded-by: —

**Why.** A fee that goes to the payee lets a payee inflate its own receipts; the check applies to the transfer and payment shapes and `payWithFee`, and a self-call has no payee.
**Cost if wrong.** Payees could disguise discounts or extract hidden charges through the fee field.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:78`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-5.
Change (2026-10-08): the payee check applies to every `MetaTransfer` (payee = `t.to`) and to `payWithFee`; a `MetaTransaction` has no payee. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §3 GC-4.
Change (2026-11-10, ua-mtx-merge T19; pay-meta-tax spec §10; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): owner O11 (T37 `3740b85e`): `payWithFee` and `payWithFeeToUA` take `PayMeta` last; their `entryRef` is always its commitment, never any value (0 included).
