### CTR-TND-0001 — Deposit and commitment are one pay signature
- old: R180 · status: current · owner: no · date: 2026-10-08 · normative: contracts/tender.md#CTR-TND-0001 · superseded-by: —

**Why.** The deposit and the bid commitment are one `pay` signature, submitted by the tender through the `executeMetaTransaction` alias (which returns the `bool` the tender decodes), so a bidder cannot commit without paying the deposit; the shape is unchanged.
**Cost if wrong.** Separate steps let a bidder commit and never deposit.
**Source.** `history/specs/2026-10-06-tender-sponsorship-shredding.md:62`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-1.
Change (2026-10-08): the deposit is a payment `MetaTransfer` (`entryRef = depositRef`) and `commitBid` takes it and calls `mtxExecuteTransfer`. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §3 GC-6.
Change (2026-11-09, group 3i): the deposit is an instance of the service pull ([CTR-MTX-0032](../contracts/metatx.md#CTR-MTX-0032)): a `UAMetaTransfer` with a `UASig` (merge R46), and `depositRef` becomes the EIP-712 digest of the tender's `Deposit` operation in the tender's domain; the §11 family notes are corrected (Soroban: SCaaS `pay` / `ua_pay` with `pay_ref`, not a SEP-41 `transfer`; Sui, Aptos: not possible on today's packages; TON: `(tenderId, commitment)` in `pay_ref` through the operation digest, not in `forward_payload`). Status: SPECIFIED (no tender contract is built).
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R33; status: SPECIFIED, the tender is not in `src` (`git grep commitBid` finds no code)): `commitBid(…, MetaTxLib.UAMetaTransfer t, IUARegistry.UASig depositSig)` calls the merged `mtxExecuteTransfer`.
