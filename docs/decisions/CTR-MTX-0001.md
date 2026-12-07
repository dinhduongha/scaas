### CTR-MTX-0001 — Payment is a MetaTransfer with entryRef ≠ 0
- old: R2(op) · status: current · owner: yes · date: 2026-10-08 · normative: contracts/metatx.md#CTR-MTX-0001 · superseded-by: —

**Why.** A payment is one signed typed `MetaTransfer` with its reference (`mtxExecuteTransfer`, `mtxPay`), not a self-call, so `PaymentSettled` keeps its fee fields and wallets show recipient, amount and reference field by field; until 2026-10-08 it was the `pay(bytes32)` shape of the single struct.
**Cost if wrong.** A separate payment entry point would duplicate the pipeline and its audit surface; making payment a self-call would lose the fee in `PaymentSettled`.
**Source.** `history/specs/2026-10-03-blockchain-payments-design.md:664`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-1, MG-5.
Change (2026-10-08): a payment is a `MetaTransfer` with `entryRef ≠ 0`, run through `mtxExecuteTransfer`, `mtxPay` or `mtxPayReceiverFee`; `PaymentSettled` unchanged. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §3 GC-4.
Change (2026-11-09, group 3i, CTR-MTX-0032): the tender's deposit and every service pull are this shape (a `UAMetaTransfer` with `entryRef ≠ 0` is a payment: there the operation's EIP-712 digest in the service's domain). Status: BUILT for the token side and the reference service (T77 `b9b130bb`).
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R20; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): a relayed payment is a `UAMetaTransfer` with `entryRef ≠ 0`, run through `mtxExecuteTransfer` or built by `mtxPay` and `mtxPayReceiverFee`; it emits `UAPaymentSettled`.
