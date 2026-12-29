### CLI-SGN-0005 — Client rebuilds operation before signing
- old: RS4-13 · status: current · owner: no · date: 2026-10-08 · normative: clients/signers-clientkeys.md#CLI-SGN-0005 · superseded-by: —

**Rule.** A client never signs server-built typed data as is; it rebuilds the operation first.
**Source.** [history/plans/2026-10-03-r3-passkey-seed.md](../history/plans/2026-10-03-r3-passkey-seed.md) line 57.
Change (2026-10-08): `checkPayment` rebuilds a payment `MetaTransfer`; `checkOwnerCall` a `SmartKeyAccount` `MetaTransaction` signed as the account (CTR-ACC-0010). Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §3 GC-6, GC-8.

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; re-review 6, PR-19). `checkPayment`'s lane nonce is the
current nonce of `payLane(entryRef)`, read from the chain through the client's RPC list and required equal to the
server's nonce, not nonce 0 alone: one request may be paid several times, one explicit confirmation per payment, and a
resend of one confirmation reuses its signed bytes. The server still supplies only the nonce, `validUntil` and the fee.
The token and amount are bound by the request's token policy: `exact` and `listed` bind both (under `listed`, one
signed row), `free` binds the payee and `entryRef` only
([signers-clientkeys](../clients/signers-clientkeys.md#CLI-SGN-0005),
[QR §3.2](../superpowers/specs/2026-11-28-qr-payloads.md#token-policy)). The built `checkPayment`, `ua-rs` policy and
SDK `prepare_pay` still require nonce 0 and an exact token and amount; their change is a later code task.

Change (owner 2026-12-16, owner: yes; controller call for the check, owner: no, owner may override; status: SPECIFIED;
re-review 7, PR-21, PR-25, Opus PR-25). This replaces the re-review 6 Change above. For a QR or chat `pay-request`,
`checkPayment` requires the lane to be the per-payment lane `payLane(keccak256(entryRef ‖ laneSalt))` and the nonce 0
([CTR-MTX-0010](../contracts/metatx.md#per-payment-lane)). `laneSalt` is the client's own input, drawn from its CSPRNG at the confirmation and kept with
the signed payment, never the server's. Nothing is read from the chain for the lane or the nonce, so an offline or
air-gapped signer checks it as well. The server supplies only `validUntil` and the fee. One confirmation yields one
signed payment, and a resend reuses its bytes. Under `listed` the bound token and amount are those of the row the payer
picked in the review. The built `checkPayment`, `ua-rs` policy and SDK `prepare_pay` still require `payLane(entryRef)` at
nonce 0 and an exact token and amount; their change is a later code task.

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; re-review 8, O:PR-28, C:PR-28, C:PR-29, C:PR-30,
C:PR-40, Opus PR-33). **Nothing forces a lane.** This replaces only the lane requirement of the re-review 7 Change above; its `listed` row
binding and its rule of one confirmation, one signed payment (a resend reuses its bytes) stand (re-review 9, RR9-3).
`checkPayment` checks no
lane derivation and requires no particular lane. For a QR or chat `pay-request` the lane and nonce are the client's
own, chosen when it prepares the payment and shown in the review (controller call): by default the first payment on
`payLane(entryRef)` at nonce 0, as built, and a further payment on another lane at nonce 0 where the token's pay-meta
entry accepts it ([CTR-MTX-0010](../contracts/metatx.md#per-payment-lane)). A lane or nonce supplied by the server is
never taken; for such a payment the server supplies only `validUntil` and the fee. A payment on a lane whose nonce is
used fails on chain, and the client switches lanes for another payment. The SDK's freshness read of the prepared lane's
nonce ([CLI-SDK-0008](../clients/scaas-sdk.md#CLI-SDK-0008), `PreparedStale`) stays and changes nothing signed.
