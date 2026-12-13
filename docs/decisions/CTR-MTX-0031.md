### CTR-MTX-0031 — The pay entries are the ERP interface: the key adds up, a refund is a reverse payment, lanes are free
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: contracts/metatx.md#CTR-MTX-0031 · superseded-by: —

**Status.** BUILT on the EVM, branch `ua-mtx-merge`, T37 `3740b85e` (free lanes, `PayMeta` on every pay entry), T42 `9e3cf553` (the node's pay jobs), T83 `ba280ade` (`payNo` as `bytes32`, the pay records); UNAUDITED. Tests `test/metatx/PayLanes.t.sol`, `PayRecords.t.sol`. The non-EVM families keep their pay-once lane until their own rounds.
**Why.** Owner O1: pay functions connect to external sales and ERP systems, and `entryRef` with its metadata is the reconciliation key; O3: one document may be paid in parts, and whether it is fully paid is the ERP's call; O12: the generic transfer path stays open and reconciles off chain.
**Cost if wrong.** A contract-side pay-once would refuse a legitimate second instalment; a reconciler that does not add the amounts of one key books a partial payment as complete or a refund as income.
**Source.** `superpowers/specs/2026-11-05-pay-meta-tax.md` §1 PT-1, §2.2, §2.3 (owner rulings O1, O3, O12, 2026-11-05).
