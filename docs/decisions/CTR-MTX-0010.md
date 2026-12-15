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

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; re-review 7, PR-21, PR-22, PR-25). One payment per
`pay-request` is wrong, since an underpayment could never be topped up. The contract and the receiver never interfere
with several payments of one request; the payer's client only limits accidental duplicates (one confirmation yields one
signed payment, and a resend or retry reuses the same signed bytes). The NEAR, Algorand, Sui and Aptos pay-meta entries
that fix nonce 0 on chain change accordingly, planned under each family round.
Controller calls with it (owner: no, owner may override): (1) each deliberate payment takes its own **per-payment
lane** at nonce 0, `payLane(keccak256(entryRef ‖ laneSalt))` with a fresh 32-byte `laneSalt` from the payer's CSPRNG at
each confirmation ([metatx.md](../contracts/metatx.md#per-payment-lane)), so a top-up never collides with a pending
payment and no nonce gap can strand one. This replaces the re-review 6 Change above ("that lane's current nonce").
(2) "Paid N times" counts the payer's settlements of that `entryRef` over the allowed tokens, never a lane nonce
([QR §9](../superpowers/specs/2026-11-28-qr-payloads.md#9-safety-on-scan)). (3) One rule on every chain: Soroban, Solana, TON and Cosmos, whose pay-meta entries also fix
`payLane(pay_ref)` at nonce 0, change with the four families above, each PLANNED in its own pay-meta row under its
family round with a second-payment fixture. The EVM contract is unchanged.
