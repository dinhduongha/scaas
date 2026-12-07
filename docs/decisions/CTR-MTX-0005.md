### CTR-MTX-0005 — Payee fee via payee co-signed UAPayeeFee
- old: R192 · status: current · owner: no · date: 2026-10-08 · normative: contracts/metatx.md#CTR-MTX-0005 · superseded-by: —

Change (2026-10-13): owner — the UA twin `uaPayReceiverFee(UAMetaTransfer t, payerAuth, fee, feeRecipient, rfValidUntil, payeeAuth)`: payer and payee are ids; the payee co-signs the same `ReceiverFee` over the payer's UA digest, a derived payee through `requireAuthorized` under purpose `receiver-fee`; event `UAReceiverFeePaid`. SPECIFIED (UA-5a). The address-path function is BUILT (P1b/P1c), not planned. Source add: owner, 2026-10-13; `history/specs/2026-10-13-ua-parity-design.md` §4.8.

**Why.** The payee fee needs the payee to consent to the fee; a co-signed `UAPayeeFee` (`ReceiverFee` / `UAReceiverFee` before) keeps both parties bound to the same numbers.
**Cost if wrong.** Without the payee signature a relayer could charge the payee arbitrarily.
**Source.** `history/specs/2026-10-06-tender-sponsorship-shredding.md:172`
Change (2026-10-08): `paymentDigest` is the digest of the payer's `MetaTransfer`; `mtxPayReceiverFee` takes `MetaTransfer t`. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §3 GC-5.
Change (2026-11-02, typed-signing CD; controller call, owner may override, TS-D19; status: documented; built in typed-signing C6; the `main` merge commit is added when it lands): `ReceiverFee(MetaTransfer payment,uint256 fee,address feeRecipient,uint256 validUntil)` nests the payer's whole struct (`UAReceiverFee` nests `UAMetaTransfer`), so the payee's wallet shows the payment's fields; before C6 the field was `bytes32 paymentDigest`. The views are `receiverFeeDigest(MetaTransfer, …)` / `uaReceiverFeeDigest(UAMetaTransfer, …)`; the event keeps the payment digest as `paymentDigest`; `uaPayReceiverFee` takes `UASig` for payer and payee.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R21; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): `UAReceiverFee(UAMetaTransfer payment, uint256 fee, address feeRecipient, uint256 validUntil)` is the token's only receiver-fee struct (`mtxPayReceiverFee`); `ReceiverFee` is no longer in `src`.

Change (owner 2026-11-12, [CTR-MTX-0086](../contracts/metatx.md#CTR-MTX-0086); status: BUILT on branch `ua-mtx-fix2-contracts`, UNAUDITED): the names only, the rule unchanged: `mtxPayWithPayeeFee`, `UAPayeeFee` (a new typehash, the same members), `UAPayeeFeePaid`, `payeeFeeDigest`, the errors `PayeeFee*`, the purpose `payee-fee`.
