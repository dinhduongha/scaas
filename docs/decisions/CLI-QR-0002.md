<a id="CLI-QR-0002"></a>
### CLI-QR-0002 — Four payload kinds in one typed, versioned, chain-bound format: canonical bytes `SQ ‖ 0x01 ‖` a deterministic CBOR map, and the `scaas:` URI of the same bytes
- old: — · status: current · owner: no · date: 2026-11-28 · normative: decisions/CLI-QR-0002.md#CLI-QR-0002 · superseded-by: —

**Rule.** The four envelope kinds are `receive` (a receiver's UA id or native address), `pay-request` (a payee's
request with an optional payer and optional signature by `to` under the off-chain purpose
`scaas.ua.purpose.pay-request.v1` in a domain with no `verifyingContract`),
`signed-op` (the hand-off object `SignedOpBlob` under the key `op`, both directions, each signature in its own slot with
its own digest: `auth` and each signature of `extra`) and `link` (a `LinkSession`'s public offer, 1,601-byte `kemPk`, no chain
uid). A part's canonical bytes are `SQ`, the version byte `0x01` (the only format version) and one map in the deterministic
CBOR subset: text keys sorted by their encoded bytes, shortest unsigned integers, byte strings, printable-ASCII text, arrays,
`true` / `false`; nothing else; a decode re-encodes and refuses any difference (`QrNotCanonical`). Envelope fields are typed per
kind (`bytes32`, `bytes`, `uint`, `u256` as decimal digits up to 2^256 − 1, `address` up to 128 bytes, `text` up to 64 bytes,
`bool`); `op` maps the blob's JSON by shape (a lowercase `0x`-hex string is a byte string, every other string text) and its
field types are `ua-rs`'s, at the digest rebuild. One crypto object per byte string; a frame's data is a transport slice,
never a parameter. The URI form is `scaas:` and the strict unpadded base64url of the canonical bytes, accepted only if it
re-encodes to itself; a symbol carries the canonical bytes as one byte-mode segment. Every info part but a `link` carries the
chain pair `(chain_id, chain_uid)` of NET-ALL-0025 (`chain_id` where the family's chain profile names one); no payload carries a secret.
**Status.** BUILT, UNAUDITED, for one kind: the format core's `pay-request` (`clients/scaas-qr`, its vectors `smartcontracts/vectors/qr/`,
CI job `scaas-qr`); the other kinds SPECIFIED (`QrNotBuilt`).
**Why.** Explicit parameters (AGENTS.md) in a form a QR holds densely: CBOR byte strings carry an ML-DSA-65 signature with its key
in two QR parts where hex needs four; one canonical form gives every language the same bytes; printable ASCII keeps Unicode
tables out of the core and control characters out of every review.
**Cost if wrong.** Two encoders that disagree on one payload; a format with a field a secret could travel in; a payee signature a
contract could accept.
**Source.** Controller design in the [QR spec](../superpowers/specs/2026-11-28-qr-payloads.md) §3, §4, after the Fable review of
2026-11-28 (findings A-2, A-3, A-6 to A-8, A-13, A-14, B-4, B-9, B-10, F-4, F-6), owner may override; the four kinds from the
owner's ruling of 2026-11-28 (receive request, payment request optionally signed by the payee, a signed intent someone else
submits and pays the gas for, the user's signed intent shown for a partner to relay; one versioned typed format with a URI form
and a canonical byte form, chain-bound).

Change (owner 2026-11-28, owner: yes): the QR spec's open question Q3 ruled: the payee's signature on a `pay-request` stays optional (its own off-chain purpose; the review names the signer and whether it is a known contact, an unsigned request under a Caution); verifying the payment details before paying is the payer's responsibility.

Change (owner 2026-11-28, owner: yes): a `pay-request`'s `relayer` is a hint — the relayer the payee suggests (one it hired to pay the gas, or itself for a hand-back). By default the payer signs with `relayer` unbound; the review offers binding to the suggested relayer as the payer's option, naming it.

Change (owner 2026-11-28, owner: yes): a readable URI form `scaas:<chain>/<token>/<kind>?<params>` for a `receive` and an unsigned `pay-request` only (chain key, not a bare chain id; named parameters in one fixed order; one canonical CBOR payload per text, re-encoding checked; never the `ethereum:` scheme; signatures never over URI text); the base64url `scaas:` form stays for every payload.

Change (controller 2026-11-28; owner: no, owner may override; status: SPECIFIED; after the Fable post-review of 2026-11-28,
A-1, A-2, A-12, D-1, D-2, D-4, E-1 to E-3, E-8, E-11, F-1 to F-3, F-6): the means of the rulings above. (a) **The chain pair.**
Every info part but a `link` carries the NET-ALL-0025 pair: `chain_uid` and `chain_id` (`uint`, present exactly when the family's
chain profile names a chain id: the EVM, Hedera); `ChainProfileMismatch` compares the pair, so a Fuji request is refused on C-Chain and the
reverse. (b) **The readable URI** exists only for a `receive` or an unsigned `pay-request` whose texts are all in the URI
unreserved set `A–Z a–z 0–9 - . _ ~` (no escapes, never the word `native` as a token), each family's canonical text kept as it is
(NET-ALL-0016), with one parameter → CBOR field table per kind; otherwise `QrNoReadableForm`, never a stripped or escaped text; a
`/` after `scaas:` marks it; `<chain>` maps to the pair through the chain-key table `ChainKeys { version, rows }`, an input of
the format core built from the release's chain profiles, one to one both ways in a version, pinned by the vectors; a readable
import carries the unsigned Caution. (c) **`relayer`**, in a `pay-request` and in a `receive` alike, is a hint: unbound =
`MODE_RESTRICT_RELAYER` and `MODE_RESTRICT_FEE_RECIPIENT` clear, `relayer` and `feeRecipient` zero (`MetaTxLib.canon`), the hint
never copied; bound = `MODE_RESTRICT_RELAYER` set and `relayer` the hint; the review's row comes from the mode bits; a silent bound
relayer's fallback re-signs the same `PayMeta`, lane and nonce unbound, never a new payment before `validUntil`. (d) **The payee
signature** has one type string (spec §3.2); an absent `payer` or `relayer` is hashed as the zero value of its type, and a
present zero one is `QrNotCanonical`; the domain's `chainId` is the pair's (0 where the family has none). "A known contact" is an
exact-id match under the active pair, the full id shown, apart from the "signed by" row. (e) The owner replaced the
token-based restriction on requests on 2026-12-16 (below). (f) The fallback after a silent bound relayer and the hint read from an unsigned text (spec §3.2) are accepted as controller calls
(post-review E-7 (b)–(d)).

Change (owner 2026-11-28, owner: yes; status: SPECIFIED; the QR spec's §12 Q8, post-review D-3 / E-7 (a)): a QR `pay-request`
does not offer the payee-fee mode. The QR formats carry no payee-fee settlement (`mtxPayWithPayeeFee`, CTR-MTX-0005): export
refuses a `pay-request` with payee-fee terms and a `signed-op` of the payee-fee entry or holding the payee's `UAPayeeFee`
authorization, and import refuses either, with `QrPayeeFeeRefused`. Payee-fee settlement stays available outside QR (metatx §13,
integration.md's inbound payments).

Change (owner 2026-12-16, owner: yes, status: SPECIFIED). Classify an off-chain request by how the payer pays.
Any token with a public path can take a public payment, including Zether and PQZ tokens. An amount-hidden payment
uses a Zether or PQZ confidential transfer. An anonymous payment uses the respective pool's request and payment
KEM key. On every channel, both `receive` and `pay-request` may carry an optional `amount` on every path.
The wallet labels it as the payee's suggestion. The payer may pay a different amount. This supersedes (e) above
and limits Q7's ban on stating a hidden amount to signed confidential operations
([CLI-QR-0005](CLI-QR-0005.md), [CLI-QR-0007](CLI-QR-0007.md)). A payee signature authenticates the suggestion
as issued. On the public path a `receive` payment is matched by `payNo` alone. A public `pay-request` uses
CTR-MTX-0003 and CTR-MTX-0026 with `PayMeta.schema` 0, 1 or 2. The scanner computes `entryRef` with its family's
`metaPayId`. The payee reconciles payments from chain events.

[QR §3](../superpowers/specs/2026-11-28-qr-payloads.md#payment-requests) defines the named fields once.
[One PqChat message kind](../clients/pqchat-core.md#payment-request) carries the same canonical bytes.
The registry-published request for many payers stays unchanged and carries no amount
(controller call 2026-12-16, [CTR-UA-0075](../contracts/accounts.md#CTR-UA-0075), ZAP-0054).

Implementation details (owner: no, status: SPECIFIED). [QR §3](../superpowers/specs/2026-11-28-qr-payloads.md#payment-requests)
uses public base units for the suggestion and binds the exact conversion of the payer's choice to the
requested output, including passed change after fees. §3.1 requires a matching payment entry for a
public `receive` with `pay_no`. §3.2 applies [CLI-SGN-0033](CLI-SGN-0033.md) to the payee's signature
domain independently of the payment metadata.
[QR §4.4](../superpowers/specs/2026-11-28-qr-payloads.md#request-parts) fixes the request maps, signature
slot and bulk encoding for every channel. Delivery remains subject to the channel's limits.

Change (2026-12-16, owner: no, status: SPECIFIED; re-review 4, Z-16, P4-24). A request paid through passed change
keeps the payer's chosen change `q` as an input of its own through every build of the withdraw, retries for another
relayer and re-proofs on a stale root included, and the proving call receives `q`, never the residual of a new fee.
A fee whose residual differs from `q` builds nothing until the payer explicitly revises the amount or the payout
([ZAP-0059](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0059),
[PQP-0093](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0093)).

Change (2026-12-16, owner: no, status: SPECIFIED; re-review 4, PR-12). A `receive` payment with `pay_no` that lands
through the generic transfer entry carries no `PaymentMeta`. The payer keeps the `PayMeta` preimage until the payment
is matched and offers it to the receiver. The receiver lists the settlement as unmatched until a preimage that
hashes to its `entryRef` names an issued `payNo`, and then matches by that `payNo`
([QR §3.1](../superpowers/specs/2026-11-28-qr-payloads.md#payment-requests)). Matching by `payNo` alone is unchanged.

Change (2026-12-16, owner: no, status: SPECIFIED; re-review 5, PR-14, PR-15, Opus PR-14). This replaces the retention
clause above. A payer's client counts the number as delivered only when the token's `PaymentMeta` joins the payer's
own settlement under the node's indexer join (same contract, first later settlement of the same `entryRef`, each
settlement taken once). It keeps the preimage with the payment's record in every case, since one node's read may forge
the join, and offers it whenever the number is not delivered (re-review 6, Opus PR-17). While it holds such
a record, a rescan of the same `receive` opens the recovery view and builds no second payment with that `pay_no`
([QR §3.1](../superpowers/specs/2026-11-28-qr-payloads.md#payment-requests)).

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; re-review 6, PR-18). Payments of a `receive` with `pay_no`
are not deduplicated. A payer may pay the same `pay_no` any number of times, with different amounts and tokens, from
one device or several. The client blocks none of them and shows no Caution or other notice for an earlier payment of
that number: a rescan of a `receive` builds a new payment as usual, whether an earlier one is pending, unmatched or
matched. Recovery of a settlement without its number stays available as its own action from the payment history
and never blocks a new payment. The receiver lists every settlement matched to a `payNo`, several per number
allowed, with no duplicate or overpaid label; what it does with them is the receiver's business. A silent bound
relayer's fallback ((c) above) stays a retry of the same `PayMeta` on the same lane and nonce, at most one of the two
landing, not a new payment; a new payment the user chooses is always allowed. This replaces the rescan clause of the
re-review 5 Change above ("a rescan of the same `receive` opens the recovery view and builds no second payment") and
QR §9's Caution on the client's own history of a payment with the same `pay_no`
([QR §3.1](../superpowers/specs/2026-11-28-qr-payloads.md#receive-payments-not-deduplicated)). A `pay-request` is
unaffected.

Change (2026-12-16, owner: no, controller call, status: SPECIFIED; re-review 6, PR-18). One confirmation of a
`receive` payment produces one signed payment: a resend or retry of that confirmation reuses the same signed bytes
(the same `salt`, lane and nonce), never a new payment
([QR §3.1](../superpowers/specs/2026-11-28-qr-payloads.md#receive-payments-not-deduplicated)).

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; re-review 6, PR-19). (1) **Repeat payments of a
`pay-request`.** A payer may pay the same public `pay-request` several times. The client signs on `payLane(entryRef)`
at that lane's current nonce read from the chain ([CLI-SGN-0005](CLI-SGN-0005.md)), one explicit confirmation per
payment, and one confirmation yields one signed payment (a resend reuses the same bytes, lane and nonce). A later scan
shows the information line "paid N times, last on <date>", with no Caution and no block
([QR §9](../superpowers/specs/2026-11-28-qr-payloads.md#9-safety-on-scan)). This replaces the offer to pay again
under a Caution at the lane's next nonce. (2) **Token policy.** The payee chooses, in the optional signed field
`token_policy`, how a public `pay-request` may be paid: `exact` (the default, never written: the named token and
amount only), `listed` (a signed list `tokens` of 1 to 16 token and amount rows; the payer picks one row) or `free`
(the token and amount are a suggestion; the payer chooses any token and amount on the same `entryRef` and the payee
reconciles, as for a `receive`). `exact` and `listed` bind the token and amount in `checkPayment`; `free` binds the
payee and `entryRef` only. A token not allowed is `QrTokenNotAllowed`, an amount other than the bound one
`QrAmountNotAllowed` ([QR §3.2](../superpowers/specs/2026-11-28-qr-payloads.md#token-policy)). The signed request bytes
change; `pay_request.json` and every client's reproducer regenerate when built.

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; re-review 7, PR-21, PR-22, PR-25, Opus PR-21, PR-22). One
payment per `pay-request` is wrong, since an underpayment could never be topped up. The contract and the receiver never
interfere with several payments of one request. The payer's client only limits accidental duplicates: one confirmation
yields one signed payment (a hung screen's second tap included), and a resend or retry reuses the same signed bytes.
The NEAR, Algorand, Sui and Aptos pay-meta entries that fix nonce 0 on chain change accordingly, planned under each
family round. Controller calls with it (owner: no, owner may override): (1) each deliberate payment of a
`pay-request` takes its own per-payment lane at nonce 0 ([CTR-MTX-0010](../contracts/metatx.md#per-payment-lane)), so a top-up or a payment
in another token never collides with a pending payment and no nonce gap can strand one; the signer checks that lane
at nonce 0 ([CLI-SGN-0005](CLI-SGN-0005.md)). This replaces the mechanism of the re-review 6 Change (1) above, the
lane's current nonce read from the chain. (2) "Paid N times" counts the payer's settlements of that `entryRef` over the
tokens the request's policy allows, from its own history and the matched settlements, never a lane nonce. (3) One rule
on every chain: Soroban, Solana, TON and Cosmos, whose pay-meta entries also fix `payLane(pay_ref)` at nonce 0, change
with the four families above. Each is PLANNED in its pay-meta row under its family round, with a second-payment
fixture; until then a repeat payment there waits for that round ([QR §9](../superpowers/specs/2026-11-28-qr-payloads.md#9-safety-on-scan)). The EVM contract is unchanged.

Change (2026-12-16, owner: no, status: SPECIFIED; re-review 7, PR-23, PR-24, Opus PR-23, PR-24). Wording of the two
owner Changes of that day. On a public `pay-request` the token-policy Change narrows the earlier Change's optional
`amount` on every path. Under `exact` (the default) `amount` is required and is what the payee requires. Under
`listed` each row carries its own token and amount, and the envelope carries neither `token` nor `amount`. The optional
suggestion, with the payer's free choice of amount, holds under `free` and on every other path and kind. Under `listed`,
`checkPayment` binds the row the payer picked in the review, never another listed row, on a signed or unsigned request
alike. Under `free` the payee reconciles every token on `(payee, entryRef)`; a `receive`, by contrast, is matched by
`payNo` ([QR §3](../superpowers/specs/2026-11-28-qr-payloads.md#payment-requests),
[§3.2](../superpowers/specs/2026-11-28-qr-payloads.md#token-policy)).

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; re-review 8, O:PR-28, C:PR-29, C:PR-36, Opus PR-31,
Opus PR-32). **Nothing forces a lane.** This replaces controller call (1) of the re-review 7 Change above (each
payment on its per-payment lane, checked by the signer). The signer checks no lane derivation and requires no
particular lane. The first payment of a `pay-request` goes on `payLane(entryRef)` at nonce 0, as today. A further
payment (a top-up) goes on another lane the client chooses at prepare, where the token's pay-meta entry accepts it:
the EVM now, each other family from its PLANNED round, recorded as the owner's for all eight families. A payment on a
used lane fails on chain, and the payer's client switches lanes for another payment
([CTR-MTX-0010](../contracts/metatx.md#per-payment-lane), [QR §9](../superpowers/specs/2026-11-28-qr-payloads.md#9-safety-on-scan)).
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
takes its lane as a named input of the prepared request that the coordinator gives every member. (5) "Paid N times" counts every finalized matching settlement, whether or not this device's history holds it;
`<date>` is the last counted settlement's block time; N = 0 shows no line; an incomplete read shows "paid at least N
times", and so does every read under `free`, whose counted tokens can miss one (re-review 9, RR9-7).

Change (owner 2026-12-22, owner: yes, status: SPECIFIED, nothing built; the taxed confidential payment's R29 and R30,
[CTR-AS-0032](CTR-AS-0032.md)). An amount-hidden `pay-request` that states a tax is the seller's
invoice for a taxed confidential payment; one that states none leaves the choice of a class or of an untaxed payment to
the payer, whose wallet says so (controller's call, the owner may override). It states the tax as a rate, `tax_rate_ppm` (1,000,000 = 100 %), or as an
amount, `tax_amount` (the unit and form of `amount`), at most one of them and never a class id, and may carry a
reference (`meta` with `salt` and `pay_no`, the one reference form; controller's call: no `pay_id`) and
`valid_until`; `amount` is the price. The payer's wallet maps the rate or the amount to a live class of the token
and refuses when none matches. The payee's signature stays optional under the same off-chain purpose and covers the
tax field that is present: when present the payer's wallet verifies it and refuses a wrong one, when absent it
shows the request as unsigned. No contract sees the request. The payee's digest gains four fields, so
`pay_request.json` regenerates when built. The rule names no token kind (PQZ kinds 12 and 13, Zether kinds 10 and 11).
A payee whose UA is a Zether key (`0x0141`) has no checked `pay-request` signing call in `ua-rs` yet: its requests are
unsigned until the Zether round adds one ([QR §3.2](../superpowers/specs/2026-11-28-qr-payloads.md#taxed-request),
[PTX-0015](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0015)).
Change (2026-12-22, fifth Codex review of the taxed payment's spec, verified first, ARCH-POS-0037; controller's calls, the owner may override; status: SPECIFIED, nothing built). On a taxed invoice the payee's digest takes `salt` and `payNo` from `meta`, as on the public path, so the signature covers the salt and with it `payId`; a `meta` with a zero salt is `QrMalformed` there, because the digest fills an absent `meta` with zeros. Beside `tax_rate_ppm`, or beside no tax field, `amount` is the suggestion and the payer's confirmed choice is the price; beside `tax_amount` it is required and cannot be edited (`QrAmountNotAllowed`). `pay_request.json` gains a signed row with a non-zero salt and its salt-only negative when built ([QR §3.2](../superpowers/specs/2026-11-28-qr-payloads.md#taxed-request), [PTX-0015](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0015)).
Change (2026-12-22, sixth Codex review of the taxed payment's spec, verified first, ARCH-POS-0037; controller's calls, the owner may override; status: SPECIFIED, nothing built). The fixed amount beside `tax_amount` is the one exception to §3's suggestion rules, stated in §3.2: it is labelled as what the payee requires, cannot be edited, and it and `tax_amount` must be exact multiples of `shieldScale` (`QrAmountNotScaled`); beside a rate or no tax field an unscaled suggestion stays visible, editable and verifiable, and the refusal is on the price chosen. On a taxed invoice `valid_until` is optional; a present zero is `QrMalformed`, because the digest fills an absent one with zero, and the invoice is `QrExpired` once the payer's clock is past the value ([QR §3.2](../superpowers/specs/2026-11-28-qr-payloads.md#taxed-request), [PTX-0015](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0015)).
