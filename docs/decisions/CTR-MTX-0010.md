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

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; re-review 8, O:PR-28, C:PR-29, Opus PR-29, Opus PR-32).
**Nothing forces a lane**, on every chain. This replaces controller call (1) of the re-review 7 Change above (the
per-payment lane, required by the signer) and records its extension to all eight families as the owner's. Neither a
contract nor a signer checks a lane derivation or requires a particular lane. A payment signed on a lane whose nonce is
already used fails on chain; the payer's client, if it wants another payment, switches to another lane. By default the
first payment of a `pay-request` goes on `payLane(entryRef)` at nonce 0, as today (the signers, `bls12381-multi` group
members, the Soroban host nonce, the cancel and the relay-fee paths unchanged for it). A further payment (a top-up)
goes on another lane the client chooses at prepare, where the token's pay-meta entry accepts it: the EVM now, NEAR,
Algorand, Sui, Aptos, Soroban, Solana, TON and Cosmos each from its PLANNED `ua-<family>` round. The salt derivation
stays only as an optional client convention for a further payment's lane
([metatx.md](../contracts/metatx.md#per-payment-lane)).
Controller calls with it (owner: no, owner may override): (1) a first payment is judged per confirmation, over each
attempt the client signed for it (the original and a bound payment's unbound fallback) by the attempt's canonical
operation digest, which the client reproduces ([NODE-LANE-0006](../node/submit-lanes.md#NODE-LANE-0006)), not the hash
it signed (the two differ on native Soroban, [NET-SOR-0016](../networks/soroban.md#NET-SOR-0016)): paid once any attempt
ends `Landed` under [CLI-SDK-0018](../clients/scaas-sdk.md#CLI-SDK-0018) (the decisive read at the final block), an
executed event seen before that being pending; not paid once every attempt has ended without its executed event
(`Consumed` or `Expired`; a collision, another device paying first on the same lane with other bytes, is one possible
cause, the user's cancel another); a node's `consumed` before that is shown as pending, and no replacement payment is
offered for it, the user's own further payment staying allowed; never matched by lane, which a settlement does not
carry (re-review 9, RR9-1; re-review 10, RR10-1 to RR10-3; re-review 11, RR11-1 to RR11-3, F11-1, F11-2). Only a new explicit confirmation pays again, never an
automatic re-sign: after `Consumed` on another lane, after `Expired` on the same unspent lane too (re-review 12, F12-2). (2) The client reads whether
a token's pay-meta entry accepts another lane from the chain profile's per-family capability `pay_meta_any_lane`
(true on the EVM, SPECIFIED; PLANNED on every other family until its round sets it) and offers no further payment where
it is false, the review saying why. (3) The client itself chooses the lane and nonce when it prepares the payment
(nonce 0 on the chosen lane, for the first and every further payment: a client rule, no signer check; re-review 10,
RR10-7), shows them in the review and signs exactly them; a lane or nonce supplied by a
server is never taken. This is the client's choice, not a forced lane. (4) A `bls12381-multi` group's further payment
takes its lane as a named input of the prepared request that the coordinator gives every member.
