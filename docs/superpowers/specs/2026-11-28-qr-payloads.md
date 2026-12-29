# QR payloads in SCaaS clients: design

**Status:** SPECIFIED or PLANNED per section. BUILT, UNAUDITED (2026-12-29): the format core's `pay-request` in `clients/scaas-qr`,
its vectors, and the SDK's and the CLI's calls for an invoice on the amount-hidden path; nothing else. A frame written now, built after the pre-freeze tag and before
the freeze (owner 2026-11-28). Its rules are [CLI-QR-0001](../../decisions/CLI-QR-0001.md) to
[CLI-QR-0008](../../decisions/CLI-QR-0008.md) in decisions.md; this spec carries the design, the figures, the reasons and the
owner's questions and rulings (§12). Sources: the payment references and PayMeta ([metatx §6](../../contracts/metatx.md#CTR-MTX-0003),
[CTR-MTX-0026](../../contracts/metatx.md#CTR-MTX-0026)), the payee self-relay row ([metatx §12](../../contracts/metatx.md#payers)),
the hand-off object ([SDK spec §27.5](2026-11-17-scaas-sdk.md), [CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009), as built in
`clients/scaas-sdk/src/wallet/handoff.rs`), the CLI's hand-off blob ([scaas-cli.md §2](../../clients/scaas-cli.md)), the review
and sign-after-confirm rules ([CLI-SDK-0035](../../decisions/CLI-SDK-0035.md), [CLI-SDK-0036](../../decisions/CLI-SDK-0036.md),
[CLI-PQV-0018](../../clients/pqvault-core.md#CLI-PQV-0018)), the hidden receive QR
([CLI-SGN-0014](../../clients/signers-clientkeys.md#CLI-SGN-0014)), the link channel
([CLI-UAL-0012](../../clients/ua-libraries.md#CLI-UAL-0012)), the typed structs (`smartcontracts/vectors/typed/typed_ops.json`) and
the PQZ and Zether sizes ([pq-zero-knowledge.md](../../contracts/pq-zero-knowledge.md), the Zether prover's vectors). No
contract or contract byte format changes. Reviewed by Fable on 2026-11-28 (four areas: format, cross-layer clients, security, cryptography); every P1 and P2 is fixed
in this revision or put to the owner (§12; Q1 to Q7 ruled 2026-11-28); P3s left open: the taxed-token request (§3.2), a component doc
`docs/clients/scaas-qr.md` when the crate is built, the fountain overhead simulation (§11). Post-review by Fable the same day (four
areas: spec, cross-layer, adversarial, cryptography) after the owner's rulings: every finding fixed in this revision, the one put
to the owner ruled the same day (§12 Q8). UNAUDITED.

**Contents**

1. [Scope and place](#1-scope-and-place)
2. [The crate `scaas-qr`](#2-the-crate-scaas-qr)
3. [Payload kinds](#3-payload-kinds)
4. [The canonical form](#4-the-canonical-form)
5. [Size: the split by meaning](#5-size-the-split-by-meaning)
6. [Proofs and ciphertexts](#6-proofs-and-ciphertexts)
7. [Decode bounds](#7-decode-bounds)
8. [Export and import](#8-export-and-import)
9. [Safety on scan](#9-safety-on-scan)
10. [Vectors](#10-vectors)
11. [Tests and gates](#11-tests-and-gates)
12. [Owner questions](#12-owner-questions)
13. [Appendix: refusals](#13-appendix-refusals)

## 1. Scope and place

**SPECIFIED.** A QR code in SCaaS is a transport for data the SDK already has a typed form of: a receive request, a payment
request, a signed operation handed to the party that submits it, and the public half of a device link. One versioned, typed
format, in one crate, is shared by scaas-app, `scaas-tui` and the CLI ([CLI-QR-0001](../../decisions/CLI-QR-0001.md)). A QR adds
no new authority: whatever a scanned payload asks for is reviewed, quoted and confirmed exactly as the same operation typed by
hand, and a signed operation in a QR is judged by the hand-off import's checks.

Out of scope: a QR that a contract or the node reads (none does), wallet-connect style sessions, and importing EIP-681 or other
wallets' URI schemes (the one EIP-681 export for a `receive` aside, §8.1, §12 Q5).

Changes to earlier frames, by the owner's ruling of 2026-11-28:

- The TUI spec's non-goal "No QR codes" ([TUI spec §1](2026-11-17-scaas-tui.md)) is lifted for the payloads here (§8.5).
- The CLI's "no other offline format" (owner 2026-11-27, CLI spec Q3) reads "no offline format but the hand-off blob, in its
  JSON form or in the QR forms of this spec" ([scaas-cli.md §2](../../clients/scaas-cli.md), the CLI spec, the Change under
  CLI-SDK-0017 in decisions.md).
- The payee self-relay rows' "QR (EIP-681-style) tooling" ([metatx §12](../../contracts/metatx.md#payers),
  [integration.md](../../integration.md)) is this spec, not EIP-681.
- The SDK spec's registration blob "passed out of band (a QR code, a message)" (§7) has no QR form (§3.5).

Changed by the owner's ruling on §12 Q7 (2026-11-28): the SDK's refusal to import a confidential operation (SDK spec §27.5 (g) 9,
CLI-SDK-0033 (49) (c), `ImportKindRefused`) is lifted for scan and submit only, and the hand-off blob's JSON cap rises from
256 KiB to 1 MiB, when built (§6; recorded under CLI-SDK-0032 as a pointer).

## 2. The crate `scaas-qr`

**SPECIFIED** (owner 2026-11-28, [CLI-QR-0001](../../decisions/CLI-QR-0001.md)). A crate of its own, `clients/scaas-qr`, in two
layers:

| Layer | Holds | Depends on | Built for |
|---|---|---|---|
| Format core (default features) | the payload types (§3); the canonical bytes and both `scaas:` URI forms (§4; the readable one over the caller's chain-key table); the split into info, signature and bulk parts and their assembly (§5, §6); the fountain coder (§5.4); the part binding and bulk pin checks; every bounded decode (§7) | no image library, no `scaas-sdk`, no `ua-rs` | every target, `wasm32-unknown-unknown` included |
| Image layer (feature `image`) | QR symbol encoding (one explicit byte-mode segment); PNG, SVG and APNG writing; PNG, JPEG and APNG frame decoding; the terminal renderer (§8.5) | the format core and the image crates below, all pure Rust | native targets and `wasm32` |

The dependency points one way, as `scaas-profile`'s does: `scaas-sdk` depends on the format core, never the reverse, and takes
no image crate; `scaas-tui`, the CLI and scaas-app link the crate with `image` where they draw or scan a symbol. scaas-app's
web and extension front-ends build the image layer for `wasm32` and feed it the frames of the page's camera, so every
front-end draws and reads symbols with the same code ([stack.md](../../clients/stack.md) rule 10).

**A feature, not a sibling crate.** One crate keeps one version, one vector reader, one `deny.toml` and one fuzz target for
the two layers, which change together whenever the format does. The risk of a feature, Cargo's feature unification pulling
the image crates into a build that did not ask for them, costs size only (the image layer signs nothing and holds no
secret), and the gate checks it: `cargo tree -e features` of the SDK shows no `image` feature, and a `wasm32` build of the
core alone runs in CI (§11).

**What the crate does not do.** It signs, verifies, encrypts and decrypts nothing. Its hashes (`keccak256` for the part
binding and the bulk pins, SHA-256 and CRC-32 inside the fountain coder) are integrity checks of the transport over public
bytes: an exception to the letter of [CLI-SDK-0001](../../clients/scaas-sdk.md#CLI-SDK-0001) ("every hash a byte format fixes stays
in `ua-rs`") recorded in CLI-QR-0001. They are never the guard: the guard is `ua-rs`'s rebuild of every signed digest from the
assembled payload and the check of every signature (§5.2 (3)), which always runs.

**Candidate crates** (PLANNED; each pinned exactly at its newest release at least 14 days old when the crate is built, and
covered by the crate's own `cargo deny` (dev-dependencies included) and `cargo audit` gate, as `scaas-matrix` is; licences as
their manifests declare them, checked again by `cargo deny` against the SDK's allow-list):

| Use | Layer | Candidate | Licence | Note |
|---|---|---|---|---|
| Keccak-256, SHA-256 | core | `sha3`, `sha2` (RustCrypto) | MIT OR Apache-2.0 | already in the client tree through `ua-rs` |
| CRC-32 | core | `crc32fast` | MIT OR Apache-2.0 | the fountain coder's checksum |
| base64url | core | `base64` | MIT OR Apache-2.0 | already in `scaas-profile`; strict decoding (no padding, zero trailing bits) |
| Deterministic CBOR subset | core | written in the crate (about 300 lines, §4.2) | — | the canonical check, the depth bound and the refused major types exact; `ciborium` (Apache-2.0) at most as a test oracle |
| Fountain coder | core | written in the crate after the published UR fountain algorithm (§5.4) | — | checked by the algorithm's published reference cases; no oracle crate |
| QR symbol encoding | image | `qrcode` | MIT OR Apache-2.0 | one explicit byte segment (its optimiser could pick a Kanji segment that some readers mangle), fixed ECC level, version range |
| QR decoding | image | `rqrr` (MIT OR Apache-2.0), else `rxing` (Apache-2.0) | as listed | the small one first; the chosen one must return the byte segment exactly: the binary vectors decide (§10) |
| PNG and APNG write and read | image | `png` | MIT OR Apache-2.0 | APNG frames and delays |
| JPEG read | image | `zune-jpeg` | MIT OR Apache-2.0 OR Zlib | directly, or through `image` |
| Image container | image | `image`, `default-features = false`, features `png` and `jpeg` only | MIT OR Apache-2.0 | its `Limits` bound every decode (§7); no GIF, WebP, TIFF decoders |

## 3. Payload kinds

**SPECIFIED** ([CLI-QR-0002](../../decisions/CLI-QR-0002.md)) for `receive`, `pay-request` (its payer optional), `signed-op`
(confidential operations included, §6) and `link`; PLANNED only where marked. A payload is one **info part**, followed by the
**signature parts** and **bulk parts** the info part declares (§5, §6):

| Kind | Who shows it | Who scans it | Signature parts | Bulk parts |
|---|---|---|---|---|
| `receive` | a receiver | a payer | none | PQZ payout keys when present |
| `pay-request` | a payee (its client or ERP) | a payer | the payee's signature, optional | PQZ payout keys when present |
| `signed-op` | a signer | the party that submits it and pays the gas | the entry's signature, and each further signature the entry takes | for an operation with a proof or ciphertexts (§6) |
| `link` | a new device | the user's existing device, in its "link a new device" flow | none | none |

<a id="payment-requests"></a>
**Off-chain payment requests (SPECIFIED, owner 2026-12-16).** The two request envelopes below share the following fields
on every channel, including [PqChat](../../clients/pqchat-core.md#payment-request). The required `payment` field
(`text`) names how the payer pays. The same Zether or PQZ token can have a public path. Never infer the path from the token.

| `payment` | Operation | Destination and path-specific fields |
|---|---|---|
| `public` | Public transfer or payment on any token with a public path | The public fields of §3.1 or §3.2, including when the token also supports confidential transfers |
| `amount-hidden` | Zether confidential transfer or PQZ confidential transfer | Token and recipient UA. The SDK reads the transfer key from the registry or token under the respective protocol |
| `anonymous` | Zether pool payment or PQZ pool payment | Token, recipient UA and the `pool` map below, including the payment KEM public key |

**Suggested amount.** On all three paths, `amount` is optional (`u256`, §4.3), except where §3.2's
[token policy](#token-policy) narrows this rule on a public `pay-request` (re-review 7, PR-23, PR-24, Opus PR-23):
under `exact`, the default, `amount` is required and is what the payee requires; under `listed` each row carries its
own amount and the envelope none; only under `free` is it a suggestion there. One more exception, stated in
§3.2 and nowhere else: beside `tax_amount` on a [taxed invoice](#taxed-request) the amount is required, is
labelled “Payee requires” and cannot be edited, and every rule of this section on the suggestion, its label and
the payer's choice is read with it. The wire value and the value
in the payee's digest count the token's smallest **public** units (the native coin's smallest units for a
native payment). Display each amount, the suggestion and the payer's choice, in its own token using that token's
decimals (under `free` the payer may choose another token than the suggestion's), without rounding. If the decimals are unknown, label the integers as base units. When the suggestion is absent,
ask the payer to enter an amount. Never substitute zero for an omitted suggestion.
The wallet always shows the payment path. On export and import it labels a present value “Payee’s suggestion” (on a public `pay-request` under `exact` and
`listed`, “Payee requires” and “Payee accepts”, §3.2). Anyone who can read
the request can read the suggestion, even for a private payment. The payer can enter any amount the operation allows (on a public `pay-request` only under `free`, §3.2's [token policy](#token-policy)).
Show “You pay” separately. Use the payer's choice for the quote, review, confirmation, proof where required and
payment signature. Changing that choice requires a fresh quote and confirmation. It leaves the original request
and any payee signature intact. Neither the suggestion nor that signature proves payment. Never copy the suggestion into a confidential `signed-op` (§6).

**Payer's choice.** Parse the choice exactly into whole public base units `p`. A public payment uses `p`
directly. For an amount-hidden transfer or anonymous payment, read the selected token's `shieldScale` from
the active chain through the SDK. One shielded unit costs that many public units
([CTR-ZTH-0004](../../contracts/zether.md#CTR-ZTH-0004), [PQZ accounting](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0017),
[ZAP-0014](2026-11-30-zether-anonymity-contract.md#ZAP-0014), [PQZ pool accounting](2026-11-30-pqz-anonymity-contract.md)).
Require a positive scale and an exact quotient `q = p / shieldScale`. Never assume a missing scale is one.
For fractional base units or a nonzero remainder, report `QrAmountNotScaled` and ask for a new choice before
quoting, proving or signing. An unrepresentable suggestion remains visible, editable and verifiable.

**Requested output.** Bind `q` to the output that pays the request. Apply the operation's range, denomination
and fee checks. For a confidential transfer use the recipient's credit, for a pool deposit the payee's note
value and for a requested withdrawal payout the payout amount `w`.

When a `CREATOR` withdrawal pays the request through passed change, show the request's payee and `q`
separately from the payout recipient, `w` and each fee. For a note of value `v`, check the change on every
build, including retries, in shielded units.

- Zether requires `v − w − fee = q` ([ZAP-0075](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0075)).
- PQZ requires `v − w − fee − feeB − feeL = q`, counting only applicable fees
  ([PQP-0114](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0114)).

Pass the request's five payee terms and `q` as the expected change to the proving call. A mismatch is
`Argument`, with no proof or send for that build. A fee change requires a fresh quote and confirmation
of both outputs and the fees before submission. If keeping `w` changes the residual, the payer must
explicitly choose the new amount or revise the payout to preserve `q`. Show any earlier live attempt
alongside the new one.

**Validation.** Apply the same checks on export and import. Refuse a missing or unknown path or a token that cannot
use the selected path (`QrMalformed`), and a field from another path (`QrFieldUnknown`). Never fall back to a public
payment. Apply the ordinary type, bound and canonical checks to `amount` (§7). Its presence, absence or difference
from the payer's choice never causes a refusal, except as §3.2's token policy requires on a public `pay-request`
(`exact` without `amount` is `QrMalformed`; a payment other than the bound amount, `QrAmountNotAllowed`). The unlisted-token Caution of §9 still applies.

**Anonymous requests.** Use the envelope's `chain_uid`, `token` and recipient UA once for the pool's `chainUid`,
20-byte token address and `recipient`. The `pool` map holds `family`, `kemVersion`, `kemPkHash`, `kemPk`, `k` and `a_k`.
Use §4.3 unsigned integers for numbers and byte strings for keys, hashes and the pool address. Apply the following
wire lengths and checks before building a payment, including the chain, token, family and `keccak256(kemPk)` check.

- Zether uses family 1 and [ZAP-0054](2026-11-30-zether-anonymity-contract.md#ZAP-0054),
  [ZAP-0055](2026-11-30-zether-anonymity-contract.md#ZAP-0055) and [ZAP-0076](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0076).
- PQZ uses family 2 and [PQP-0080](2026-11-30-pqz-anonymity-contract.md#PQP-0080),
  [PQP-0090](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0090) and [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092).
  Only a request offering a hidden PQZ-account payout adds `pool.bundle`, the named map of
  [PQP-0115](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0115). Its large keys use §6.1.

The suggestion belongs only to the off-chain envelope. The public, reusable registry request for many payers
([CTR-UA-0075](../../contracts/accounts.md#CTR-UA-0075), ZAP-0054) remains unchanged, with no amount or expiry
(controller call 2026-12-16). Paying by UA alone follows the registry checks of the respective pool.

### 3.1 `receive`

**SPECIFIED.** A receiver supplies the chain pair (§4.3), `payment`, the optional suggestion above, `token` and
`to_ua` (a UA id). An anonymous request also supplies `pool`. Only a public request may substitute `to_address`
(the family's native address) for `to_ua`, omit `token` for the native coin, or add `pay_no` (as `PayMeta.payNo`)
and a `relayer` hint (§3.2).

**Public path.** Without `pay_no` the payer's client builds a transfer. With `pay_no`, export and import
require a nonzero value and a payment entry for the chosen chain, asset and destination that emits that
value as `PaymentMeta.payNo` ([CTR-MTX-0026](../../contracts/metatx.md#CTR-MTX-0026)). Otherwise refuse
with `QrPayMetaRefused`, including on a v1 entry or a plain native transfer. Never drop the number or
fall back to a transfer. The client uses that entry with its own `PayMeta` (a fresh nonzero `salt`, the
scanned `pay_no`, `save` false, schema 0, empty `body`). Such a payment's `entryRef`
is the payer's, so the receiver matches it by `payNo` alone, through the `PaymentMeta(payId, payNo, …)` event and the
`UAPaymentSettled` of the same `payId` (a path [integration.md](../../integration.md) gains when built), never by the
`(token, payer, payee, entryRef)` key of a payment request.

**Settlement without `PaymentMeta`** (SPECIFIED; re-review 4, PR-12). Any submitter can land the same signed
`UAMetaTransfer` through the generic `mtxExecuteTransfer` or `mtxBatchTransfer`, which emit no `PaymentMeta`
([CTR-MTX-0026](../../contracts/metatx.md#CTR-MTX-0026), [CTR-MTX-0031](../../contracts/metatx.md#CTR-MTX-0031)).
The transfer settles and its nonce is spent, so the payment is made once and the receiver lacks only its number.
The payer's client keeps the `PayMeta` preimage in the payment's record, beside the signed payment. Once the
payment lands, the client finds its own settlement: the `UAPaymentSettled` of the paid token in the landing
transaction with its signed `entryRef`, payer, payee and amount. It treats the number as delivered only when a
`PaymentMeta` with `payId = entryRef` joins that settlement under the node's indexer rule
([job-api](../../node/job-api.md#paymeta-relayfee-jobs), *Indexer*): emitted by the same token contract, the
settlement being the first later one of the same `entryRef` (and the same `from` where the event carries one), each
settlement taken by one `PaymentMeta` in log order (re-review 5, PR-14). A `PaymentMeta` of another contract, or
one that the rule joins to another settlement of the same `entryRef`, delivers nothing. The client keeps the
preimage (a few words) as long as it keeps the payment's record, restarts included, whether or not the number reads
as delivered, since a read from one node may forge the join ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)), and
the payment's view can always hand it over (re-review 5, Opus PR-14; re-review 6, Opus PR-17). Without a delivered
number, the client shows the payment as settled without its number, and its payment history offers, as an action
of its own, to hand the preimage to the receiver over any channel; that recovery never blocks a new payment.
<a id="receive-payments-not-deduplicated"></a>**Payments of one `pay_no` are not deduplicated** (owner 2026-12-16,
[CLI-QR-0002](../../decisions/CLI-QR-0002.md); it replaces re-review 5's PR-15 rule and closes re-review 6's PR-18). A
payer may pay the same `pay_no` any number of times, with different amounts and tokens, from one device or several. A
rescan of a `receive`, before or after a restart, builds a new payment as usual (a fresh `salt`), whether an earlier
payment of that number is pending, unmatched or matched; the client blocks nothing and shows no Caution or other
notice for it. One confirmation produces one signed payment: a resend or retry of that confirmation (another
gateway, a restart, a hand-off sent again) reuses the same signed bytes, the same `salt`, lane and nonce, never a new
payment. §3.2's fallback after a silent bound relayer, its one re-signature, is a retry of the same `PayMeta` on the same lane and
nonce, at most one of the two landing, not a new payment. The receiver lists every settlement matched to a `payNo`,
several per number allowed, with no "duplicate" or "overpaid" label; what it does with them is its own business.
The receiver lists a
`UAPaymentSettled` to it with a nonzero `entryRef` and no `PaymentMeta` joined to it by that rule as unmatched, and never
matches it by amount, payer or time. Given a preimage, the receiver requires `metaPayId(preimage) = entryRef` under
its family's `metaPayId` and the preimage's `payNo` equal to a number it issued, then matches by that `payNo`.
Matching stays by `payNo` alone, read from `PaymentMeta` or from a verified preimage.

**All paths.** The receive payload stays hidden in every form (the symbol, both URI
forms of §4.1, the EIP-681 export of §8.1) for an account without a backup while the backup switch is on
([CLI-SGN-0014](../../clients/signers-clientkeys.md#CLI-SGN-0014)).

**scaas-app's default build** (no SDK, no SCaaS signing) shows a `receive` with `to_address` for a native account it holds,
and scans only such a `receive`, in the symbol or either URI form. It maps the chain pair through its release's
chain-key table (§4.1) and refuses an unknown pair (`ChainProfileMismatch`). After the public path check above,
it refuses an otherwise valid `receive` with `to_ua` or `pay_no` and every other kind (`QrNeedsScaas`).
Its native wallet shows the review before confirmation and replaces the SDK's review and quote in §9.
Every other rule of §9 holds.

### 3.2 `pay-request`

**SPECIFIED.** Every `pay-request` carries the chain pair (§4.3), `payment`, `to` (payee UA, `bytes32`) and, except
under `listed` (whose rows carry the tokens, [token policy](#token-policy)), `token`.
It may include the §3 suggestion and `payer` (subject id, `bytes32`, absent when anyone may pay). An anonymous
request also carries `pool`. The amount-hidden and anonymous paths use their own operation, expiry and replay
rules. Neither uses `PayMeta`, the public payment's `metaPayId` reference or its `payLane(entryRef)`, with one
exception: the invoice of a taxed confidential payment carries `meta` as the preimage of its `payId`, computed by
`metaPayId` and never sent on chain as a `PayMeta` ([below](#taxed-request)).
[Zether](../../contracts/zether.md) and [PQZ](../../contracts/pq-zero-knowledge.md) confidential transfers
each produce their own protocol's `entryRef`.

**Public path only.** Add the named fields of [CTR-MTX-0003](../../contracts/metatx.md#CTR-MTX-0003) and
[CTR-MTX-0026](../../contracts/metatx.md#CTR-MTX-0026), `meta` (`salt`, `pay_no`, `save`, `schema`, `body`) and
`valid_until` (the request's `issued_valid_until`). Optional `relayer` is a **hint** (owner 2026-11-28),
the relayer the payee suggests, e.g. one it hired to pay the gas, or
itself when it self-relays and wants the signed payment handed back (§8.6). The payer's review offers it as an option: by
default the payment is signed with `relayer` unbound (any relayer may submit it); the payer may choose to bind it to the
suggested relayer, and the review then names that relayer. The hint never binds anything by itself.

<a id="token-policy"></a>**Token policy** (owner 2026-12-16, [CLI-QR-0002](../../decisions/CLI-QR-0002.md); SPECIFIED, public path
only). The payee chooses in the request which token and amount a payment may use, in the optional info field
`token_policy` (text), one of three values:

| `token_policy` | Request fields | What the payer may pay | `checkPayment` binds ([CLI-SGN-0005](../../clients/signers-clientkeys.md#CLI-SGN-0005)) |
|---|---|---|---|
| absent: `exact` | `token` and `amount`, both required | That token and amount only | payee, `entryRef`, token and amount |
| `listed` | `tokens`: 1 to 16 maps of `token` (address) and `amount` (u256), distinct tokens, in the payee's order; no envelope `token` or `amount` | One listed row: its token and its amount | payee, `entryRef` and the token and amount of the row the payer picked in the review, never another listed row, on a signed or unsigned request alike |
| `free` | `token` and optional `amount`, a suggestion (§3) | Any token and amount, on the same `entryRef` | payee and `entryRef`; the token is the payer's choice, pinned from its own profile ([CLI-SGN-0008](../../clients/signers-clientkeys.md#CLI-SGN-0008)), and the amount its confirmed choice |

`exact` is the default and is never written: a present `exact` is `QrNotCanonical`. A value other than `listed` or
`free`, `exact` without `amount`, or `listed` with no row, more than 16 rows or a repeated token is `QrMalformed`.
`tokens` without `listed`, and an envelope `token` or `amount` beside `listed`, is `QrFieldUnknown`. On `exact` and `listed` the payer cannot edit the amount, so the §3
rule that the payer may pay any amount holds on a public `pay-request` only under `free`. The review shows "Payee
requires <amount> <token>" (`exact`), "Payee accepts" with each listed row and the payer's pick (`listed`), or "Payee
suggests <amount> <token>; you choose the token and amount" (`free`), then "You pay". A payment whose token is not
allowed is `QrTokenNotAllowed`; one whose amount differs from the bound amount is `QrAmountNotAllowed`; zero
signatures either way. Under `exact` and `listed` the payee reconciles on `(token, payee, entryRef)`
([CTR-MTX-0031](../../contracts/metatx.md#CTR-MTX-0031)), with the payer where the request names one; under `free` it
reconciles every token on `(payee, entryRef)`, with the payer where the request names one (a `receive`, by contrast,
is matched by `payNo`). A request with a `token_policy` has no readable URI
form (`QrNoReadableForm`). The signed request bytes change with this field: `pay_request.json` and every client's
reproducer regenerate when the change is built (AGENTS.md, "Clients and vectors"); no vector is edited before then.

**What unbound and bound mean in the signed struct** ([`MetaTxLib.canon`](../../contracts/metatx.md#digest), AGENTS.md). Unbound (the
default): the payer's `UAMetaTransfer` has `MODE_RESTRICT_RELAYER` and `MODE_RESTRICT_FEE_RECIPIENT` clear, and `relayer` and
`feeRecipient` are zero in the message and in the digest; the hint is never copied into the struct. Bound: `MODE_RESTRICT_RELAYER`
set and `relayer` the hint. The review's relayer row is derived from the mode bits, never from the field: it says who may submit
(unbound: anyone; bound: that relayer only) and, where the payment carries a fee, who takes it (unbound: whoever submits it).
The path follows: unbound, the payer's own submit path (`SubmitPath::Auto`: its gateway, or its own self-relay) or a hand-off any
relayer may land; bound, a hand-off for that relayer (§8.6). A bound relayer that stays silent: the payer's fallback re-signs the
same `PayMeta` on the same lane and nonce, unbound: it changes only the relayer binding (the mode bits and `relayer`),
and every other signed field, the chain, the token contract, the payer, the payee, the amount and `entryRef` included,
stays, so at most one of the two lands; the fallback is never a new payment (another lane, token or `salt`)
before the first one's `validUntil` has passed (re-review 8, PR-34). A new
payment of a `receive` ([§3.1](#receive-payments-not-deduplicated)) or of a `pay-request` (§9) that the user chooses is
always allowed. A hint read from an unsigned request or a readable text is the text's, not
necessarily the payee's: bound to a relayer a man in the middle chose, a payment can be delayed until its `validUntil`, never
redirected, since every other field is signed.

**Without `payer`** the public request is the payee's to reconcile (owner 2026-11-28, Q2): it is matched on `(token, payee, entryRef)`
over every payer ([CTR-MTX-0003](../../contracts/metatx.md#CTR-MTX-0003)'s payer-less case), and a stranger's payment then counts.

**No payee-fee settlement** (owner 2026-11-28, §12 Q8). The QR formats carry no payee-fee settlement
([CTR-MTX-0005](../../contracts/metatx.md#CTR-MTX-0005), `mtxPayWithPayeeFee`): a `pay-request` has no fee-mode field, and
`Qr::pay_request` and `Qr::sign_pay_request` refuse a request whose terms say the payee pays the token fee (the integration's
`fee_paid_by_payee`, `payee_fee_amount`) with `QrPayeeFeeRefused`; on import, a `pay-request` envelope holding such terms
(`fee_paid_by_payee`, `payee_fee_amount` or `payee_fee`) is `QrPayeeFeeRefused`, named before the unknown-field check. The
payee-fee settlement stays available outside QR, as metatx §13 and [integration.md](../../integration.md#inbound) state. On the
public path the scanner computes `entryRef` itself with its chain's own `metaPayId` (metatx §6: v3 on the EVM; on a family still on the v1 form
`pay_no` must be zero, `save` false and `body` within the family's cap, else `QrPayMetaRefused`); the request carries no
`entryRef` field. `schema` is 0, 1 (note) or 2 (structured reference); a bound call (3) or an encrypted body (4) is
`QrSchemaRefused`, because the payer must read what it signs. A request on a token whose pay entry is the taxed one is
PLANNED with the regulated kinds' client support.

<a id="taxed-request"></a>**Amount-hidden path, taxed confidential payment** (owner 2026-12-22,
[CLI-QR-0002](../../decisions/CLI-QR-0002.md)'s Change; BUILT in the format core, the SDK and the CLI, UNAUDITED). An amount-hidden `pay-request`
that carries one of the two tax fields below is the seller's invoice for a taxed confidential payment
([PTX-0015](2026-12-22-pqz-taxed-payment.md#PTX-0015)). On this path a request may carry:

- **the tax, as a rate or as an amount, never as a class id:** `tax_rate_ppm` (`uint`, 0 to 1,000,000;
  1,000,000 = 100 %) or `tax_amount` (`u256`, in the unit and form of `amount`: the token's public base units,
  converted as `amount` is, `QrAmountNotScaled`). Both are optional; both present, a rate above 1,000,000, or
  `tax_amount` without `amount`, is `QrMalformed`. The payer's wallet maps the field to a live class of the token
  and refuses when none matches (PTX-0015); with neither field the request does not say whether tax is due: the payer's wallet
  says so and the payer chooses a live class or an untaxed confidential payment, never the wallet (PTX-0015);
- **a reference:** `meta` with a non-zero `salt` (a zero one is `QrMalformed`: the digest fills an absent `meta`
  with zeros, so only a non-zero salt tells a reference from none), `save` false, `schema` 0 and an empty `body`,
  from which the payer's wallet
  computes `payId = metaPayId(meta)`. It is the one reference form, and the one use of `meta` off the public
  path: the preimage of the taxed entry's `payId`; no `PayMeta` goes on chain;
- **an expiry:** `valid_until`, optional. Absent: the invoice does not expire. Present, it is non-zero (a zero
  is `QrMalformed`: the digest fills an absent `valid_until` with zero, so only a non-zero value tells an expiry
  from none), and the invoice is `QrExpired` once the payer's clock is past it (`now > valid_until`); the
  margin and the cap of §9's expiry rule are the public path's.

`amount` is the price, the net before tax. Beside `tax_rate_ppm`, or beside no tax field, it is the §3
suggestion: optional, and the payer may choose another price, the tax then following from the class's rate for
the price chosen. Beside `tax_amount` it is required and is what the payee requires: the payer cannot edit it,
and a build at another price is `QrAmountNotAllowed` (PTX-0015). **This is the one exception to §3's
suggestion rules:** there the value is labelled “Payee requires”, and §3's scale rule for the payer's choice
applies to the two fixed values themselves, so an `amount` or a `tax_amount` that is no exact multiple of
`shieldScale` is `QrAmountNotScaled` and nothing is built. Beside a rate, or beside no tax field, nothing of §3
changes: an unscaled suggestion stays visible, editable and verifiable, and the refusal is on the price
chosen. The decode is stateless, so these fields are accepted on the
amount-hidden path of any token; a payer's client refuses a request that carries a tax field or `meta` for a
token without a live tax class (`QrFieldUnknown`), and either tax field on another path is `QrFieldUnknown`.
The payee's digest gains, after `validUntil`, `bool hasTaxRate,uint32 taxRatePpm,bool hasTaxAmount,uint256
taxAmount`, so the signature covers the field that is present, its value, and that the other is absent (an
absent one: false and zero); `salt`, `payNo` and `validUntil` are the type's own fields and take the invoice's
values. The signature stays optional under the same off-chain purpose; no contract, node or verifier service
receives the request or its signature. The signed request bytes change with these fields: `pay_request.json`
and every client's reproducer regenerate when the change is built, with rows for a signed and an unsigned
invoice, each tax field and neither, a signed invoice with a non-zero salt and its negative (the salt alone
changed, the digest rebuilt, the signature kept and its parts framed to the rebuilt info part:
`QrSignatureInvalid`), an invoice with and without `valid_until`, and each refusal above; no vector is edited before then. A taxed invoice
has no readable URI form (`QrNoReadableForm`). The rule names no token kind: it serves the PQZ kinds 12 and 13
and the Zether kinds 10 and 11 alike.

**A payee whose UA is a Zether key** (kind `zether-bls12381`, `0x0141`; SPECIFIED as a limit, nothing built).
`ua-rs` can verify that kind's Schnorr signature (its `verify` module), but it has no checked call that signs a
`pay-request` with a Zether key under `scaas.ua.purpose.pay-request.v1`: the key signs only inside the Zether
facade, under the Zether purposes (`zether-auth`, `zether-owner`, its proof of possession), and the generic
single-key signer does not take it. So such a payee issues its requests unsigned for now, and a request that
arrives with a signature of that kind is verified where `ua-rs` can and otherwise shown as unsigned with the
Caution, as §5.2 (3) states for a signer that cannot be checked. The missing piece, a checked `pay-request`
signing call for the Zether key under the existing purpose, is work of the Zether round; no signature scheme
is defined here. A payee of any other signing kind on a Zether token is not affected.

**Change (2026-12-29; BUILT in `ua-rs`, `7490ece8c`, UNAUDITED).** That call exists for the invoice: `ZetherKey::sign_pay_request`
signs an invoice's fields (`TaxInvoice`, an amount-hidden `pay-request`) with the Zether key's Schnorr signature over the
UA message of the existing purpose and the request's digest, only for the fields the person was shown and only where
the payee is that key's own UA (`Argument` otherwise, the key not used). The paragraph above stands for a request
those fields do not hold.

**The payee's signature** (optional on every path, §12 Q3). Sign the request as issued with this EIP-712 type
string, including the path, presence and value of the suggestion and every applicable pool field.

```text
PaymentRequest(bytes32 chainUid,string token,bytes32 to,string payment,bool hasAmount,uint256 amount,bytes32 salt,bytes32 payNo,bool save,uint16 schema,bytes body,uint256 validUntil,bool hasTaxRate,uint32 taxRatePpm,bool hasTaxAmount,uint256 taxAmount,bytes32 payer,string relayer,PoolRequest pool,string tokenPolicy,TokenAmount[] tokens)PoolRequest(uint8 family,uint64 kemVersion,bytes32 kemPkHash,bytes kemPk,uint32 k,bytes aK,RequestBundle bundle)RequestBundle(uint8 scope,uint64 version,bytes pqzKey,bytes32 pqzKeyHash,bytes openKem,bytes32 openKemHash)TokenAmount(string token,uint256 amount)
```

Use the [§4.4 fields](#request-parts) by name. Map `chain_uid` to `chainUid`, `valid_until` to `validUntil`
and `pool.a_k` to `pool.aK`, `token_policy` to `tokenPolicy` (absent: the empty string, `exact`). Take `salt`, `payNo` (from `pay_no`), `save`, `schema` and `body` from `meta`.
`token` and `relayer` use the envelope's address text (§4.3). `hasAmount` is true exactly when
`amount` is present, distinguishing a suggested zero from omission. Only for hashing, fill absent fields recursively
with their type's zero value (empty dynamic strings and bytes, false booleans, zero numbers and fixed bytes).
For pinned keys use §6.1's dynamic-byte hashes. The payer's choice and transport framing never enter this digest.
A present `payer` or `relayer` that is itself zero (32 zero bytes or the family's zero address) is `QrNotCanonical`.
Swapping the relayer hint on a signed request fails signature verification. The payee's UA signs through `ua-rs` under the off-chain purpose
`scaas.ua.purpose.pay-request.v1` (outside every contract's purpose list, as the seal purpose is,
[CLI-SGN-0044](../../clients/signers-clientkeys.md)). Use
`EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)` with name `SCaaS payment request`,
version `1` and the profile's chain id (0 when absent). Omit `verifyingContract`. On signing and verification,
set `domain.salt` to the pinned profile's `chain_uid`, equal to the message's `chainUid` (§4.3,
[NET-ALL-0022](../../networks/README.md#NET-ALL-0022), [CLI-SGN-0033](../../clients/signers-clientkeys.md#CLI-SGN-0033)).
The message's `salt` comes from `meta.salt` wherever the request carries `meta` (the public path, and a taxed
invoice on the amount-hidden path) and is zero otherwise. It never
supplies the domain salt. The signer must be `to`; a signature by another id is `QrSignatureInvalid`. It is verified as §5.2 (3)
states for every signer class; a payee whose signature cannot be checked here (a contract account, a key only the registry
holds when no registry read is possible) is shown as unsigned with the Caution. A signature proves who issued the request, not
that it is the scanner's order (the review says so). "A known contact" is a match of the exact id, under the active chain pair,
against the scanner's own contacts, never of a shown prefix or suffix, and the review shows the full id; "payee is a contact"
(from `to`) and "signed by <id>" (from the checked signature) are separate rows, so an unsigned request to a contact says that
the payee is known and that the request is not authenticated.

### 3.3 `signed-op`

The hand-off object `SignedOpBlob` (SDK spec §27.5 (c), as built: `v, chain_uid, family, contract, entry, struct, kind,
message, extra, signature, signer, signer_kind, ids`) carried as parts: the blob without its signatures in the info part's `op`
(§4.3), and each signature in signature parts of its own slot: `auth` for the entry's `signature`, and the name of each
signature the entry takes in `extra` (for the PQZ proof-taking entries `pqzAuth`, a full UASig over its own `PqzAuth`
statement; for the Zether owner entries `ownerSig`). An unsigned value of `extra` that is not a signature (`pqzVerdict`) stays
in `op` when it fits the info part, else it is pinned as bulk (§6.1) and is judged by the chain alone, which the review says.
Each slot carries its own `digest`: the typed digest (EIP-712 on the EVM) of its statement, which the scanner rebuilds.

Both directions of the hand-off use it:

- **Scan and submit** ("pay the partner's gas from a scanned QR"). The scanner's SDK runs `Op::import_signed` on the assembled
  blob with every check of §27.5 (c), as built (`clients/scaas-sdk/src/op/handoff.rs`), quotes it, shows the review and, on the
  user's confirm, submits it as a self-relay paid by the scanner's native key. The checks, in their order: the chain
  (`ChainProfileMismatch`; the info part's chain pair besides, §4.3); a listed token of the profile (`ChainProfileMismatch`); the kind
  (`ImportKindRefused`; a confidential kind is refused until §6's import is built); the payee: where the struct has `to` or
  `payment.to`, it is one of the scanner's ids (`ImportNotPayee`); the relayer: `MODE_RESTRICT_RELAYER` clear (unbound, `relayer`
  and `feeRecipient` zero by `canon`), or set with `relayer` the scanner's payer address, else `ImportRelayerBound` (an operation
  bound to another relayer is that relayer's to import); the fee: the envelope's `fee` and the struct's relay amount both 0
  (`ImportFeeRefused`); time left (`ImportExpired`); the lane nonce unspent (`ImportConsumed`); then the rebuild, the signer's
  kind (`ImportKindRefused`, `KindDisabled`) and the simulation from the payer (`ImportedOpRefused`). The quote is capped by the
  profile's self-relay cap: on the EVM `Limits::max_cost` with `max_gas` and `max_fee_per_gas`; on another family
  `Limits::max_native_cost`, where a chain without its row spends nothing (`FeeAboveCap`, fail closed).
- **Show for a partner.** `Op::hand_off` signs the user's own operation after its review and confirm; the front-end shows or
  exports the blob in the forms of §8 and keeps it (public data) until a chain fact ends the row (`Landed`, `Consumed`,
  `Expired`, or the user's cancel), since `Op::hand_off` returns it once.

A fee-bearing relay by a third party is not a hand-off and has no QR form here. Nor has a payee-fee settlement (§3.2, owner
Q8): `Qr::from_hand_off` refuses a blob whose `entry` is `mtxPayWithPayeeFee` or whose `extra` holds the payee's `UAPayeeFee`
authorization (`payeeAuth`), and the import refuses such a `signed-op` before any other check of its kind, both with
`QrPayeeFeeRefused`.

### 3.4 `link`

The public offer of a `ua-rs` `LinkSession`: its `kemPk` (`0x01 ‖ ek ‖ pk_X`, 1,601 bytes) and the session's start time, as
`ua-rs` exports them. A single QR at level L or M; a link is bound to no chain, so `link` is the one kind without `chain_uid`.
The 8-digit short code is not in the QR; the user compares it as today.

A camera cannot tell the user's new device from any other screen or a printout, so the source alone does not authenticate the
key: a page that says "scan to sign in" could show an attacker's offer. A `link` is therefore accepted only inside a "link a
new device" flow the user started on the existing device: in any other scanner mode, and from a file, a picked image, a paste
or a URI, it is `QrSourceRefused`; "camera" means live frames only, and the source is an input of the SDK's call that the
front-end's flow sets, never inferred by the format core. A scanned `link` ends in a confirm of its own, which says that the
scanned device will receive the whole wallet, before `link_seal` runs; an offer whose start time lies outside CLI-UAL-0012's link
window on the scanner's clock is `QrExpired`. A camera-less client (the TUI, the CLI) takes no `link` by QR. This keeps
[CLI-UAL-0012](../../clients/ua-libraries.md#CLI-UAL-0012): the authentication is the user's act of scanning their own device's
screen in that flow.

### 3.5 Not payloads

The registration blob (SDK spec §7, up to 768 KiB) has no QR form in this frame: a PQ registration with a PQZ key's proof
exceeds every bound of §6 and goes as a file, as today. No payload carries a secret: no seed, private key, key handle export,
passphrase, PQZ opening in clear, Zether sender randomness or seed, opening token, or the plaintext of an encrypted `PayMeta`
body. The envelope schemas in §§4.3–4.4 reject unknown fields. Inside `op` the
rebuild by `ua-rs` refuses any field the struct does not have, so a secret has no field to travel in.

## 4. The canonical form

**SPECIFIED** ([CLI-QR-0002](../../decisions/CLI-QR-0002.md)).

### 4.1 Bytes and URI

- **Canonical bytes** of a part: the two ASCII bytes `SQ`, the format version byte `0x01`, then one map in the deterministic
  CBOR subset of §4.2. The prefix is framing; its version byte is the only format version (`QrVersion` judges it); a `v` inside
  `op` is the carried blob's own.
- **URI form**: `scaas:` followed by the base64url encoding (RFC 4648 §5) of the same canonical bytes, no padding, one part per
  URI. It is the text form for a paste, a message, a file line and a link the platform opens. A URI is accepted only if
  encoding its decoded bytes gives back the same text: the scheme in lower case, no `//`, no padding, zero trailing bits, no
  `+` or `/`, no whitespace (`QrNotCanonical`).
- **Readable URI form** (owner 2026-11-28; SPECIFIED, built with the crate): `scaas:<chain>/<token>/<kind>?<params>`, for a
  `receive` and an **unsigned** `pay-request` only, beside the base64url form; its rules follow this list.
- **In a QR symbol**: the canonical bytes as one byte-mode segment, with no ECI header. A QR scanned by a generic camera app
  shows nothing useful, on purpose: a SCaaS payload needs a SCaaS review. No symbol carries either URI form (the EIP-681 export
  of §8.1 is the one symbol that is not canonical bytes).

**The readable URI form.** A payload has a readable text only when it is a `receive` or an unsigned `pay-request` (no signature
slot, no bulk, hence no PQZ payout bundle) and every text it would hold (the token, each
value) consists of URI unreserved characters only, `A–Z a–z 0–9 - . _ ~`, and is not the word `native`. Otherwise it has no
readable form: an export asking for one is `QrNoReadableForm`, never a stripped or an escaped text (a signed request; a Cosmos
`ibc/…` denom, a Move type `0x2::sui::SUI`, a Stellar `CODE:ISSUER`, a TON address in its user-friendly form with `/` or `+`).
A text keeps the family's canonical form as it is ([NET-ALL-0016](../../networks/README.md#NET-ALL-0016): base58, strkeys and bech32
are never case-folded; EVM hex is lower case as §4.3 states). The form has no percent-escape: a `%`, a `+` or any other byte
outside the set is `QrNotCanonical`.

- **Grammar.** After `scaas:`, a text holding a `/` is the readable form, any other the base64url form (whose alphabet has no
  `/`). `<chain>` is a chain key, `[a-z0-9-]+`; `<token>` the token's canonical text, or `native` for the chain's native coin
  (`token` absent). `<kind>` encodes both `kind` and `payment`. Start with `receive` or `pay` (for `pay-request`) and append
  nothing for `public`, `-hidden` for `amount-hidden` or `-anonymous` for `anonymous`. Then `?` and the parameters as `name=value` joined by
  `&`, each at most once, in the order of the table below, only those present; an empty value (`body=`) never appears.
- **Chain keys.** The format core's readable calls take the chain-key table as an input, `ChainKeys { version, rows }`, each row
  `(key, family, chain_id, chain_uid)`, `chain_id` absent on a family whose profile has none (§4.3). The SDK passes its
  release's table, built from its pinned chain profiles ([CLI-SDK-0015](../../clients/scaas-sdk.md#CLI-SDK-0015); on the EVM the
  rows equal `key`, `chainId` and `chainUid` of `smartcontracts/evm/chain-uids.json`); the vectors pin one version (§10) and the
  JS reference reads the same file. In one version a key names exactly one pair and a pair exactly one key (a table with a
  duplicate either way is refused when loaded), so decoding maps `<chain>` to the pair and re-encoding maps the pair back to the
  same key: C-Chain and Fuji are two keys and two pairs, never one. A key is never reused for another chain; a release whose
  table moves a key's pair (a reset of a chain SCaaS runs) is a new version, and a readable text made before it then names the
  new pair (a residual, §11). An unknown key is `ChainProfileMismatch`, its message saying "unknown chain key" (perhaps a newer
  release's), apart from "another chain".
- **Canonical.** A readable text decodes to exactly one canonical CBOR payload and is accepted only if re-encoding that payload
  under the same table gives back the same text (an unknown, duplicated or out-of-order parameter, upper-case hex, a leading
  zero, an empty value: `QrNotCanonical`). Its length is the URI line bound of §7, checked before parsing; it has at most 10
  parameters, and each value is bounded by its field's bound before it is decoded. The parser is the crate's own, over the raw
  text: no URL library decodes it first.
- **Never `ethereum:`, never signed.** It never travels as the `ethereum:` scheme (another wallet would read it as EIP-681 and
  build a call to a function that does not exist), and nothing is ever signed over URI text: a signature binds the canonical
  bytes' digest. A readable import has no signature slot, so its review always carries the unsigned Caution. The readable form
  is for display, a paste and a link; a QR symbol carries the canonical bytes. Vectors carry both URI forms of the same
  payloads.

The parameters follow §3's field sets. The first column gives the base kind before any suffix.
Only the public path takes `native`, `to_address`, `pay_no`, `relayer`, `meta` fields and `valid_until`.
“Always” for those fields applies only on that path. Append the pool rows for the anonymous path only.

| Kind | Parameter, in order | CBOR field | Type in the text | Presence |
|---|---|---|---|---|
| both | `<chain>` (path) | `chain_id`, `chain_uid` | a chain key of the table | always |
| both | `<token>` (path) | `token` | `address` text, or `native` | `native` = absent; a `pay-request` always has one (`…/native/pay` is `QrMalformed`) |
| `receive` | `to_ua` | `to_ua` | `bytes32`: `0x` and 64 lowercase hex | exactly one of `to_ua`, `to_address` |
| `receive` | `to_address` | `to_address` | `address` text | |
| `receive` | `amount` | `amount` | `u256`: decimal digits | optional suggestion |
| `receive` | `pay_no` | `pay_no` | `bytes32` | optional under §3.1 |
| `receive` | `relayer` | `relayer` | `address` text | optional (a hint, §3.1) |
| `pay` | `to` | `to` | `bytes32` | always |
| `pay` | `amount` | `amount` | `u256` | always on `pay` (public, `exact`, §3.2; re-review 7, PR-26); an optional suggestion on `pay-hidden` and `pay-anonymous` (re-review 8, PR-35) |
| `pay` | `salt` | `meta.salt` | `bytes32` | always |
| `pay` | `pay_no` | `meta.pay_no` | `bytes32` | always (zero: none) |
| `pay` | `save` | `meta.save` | `0` or `1` | always |
| `pay` | `schema` | `meta.schema` | decimal digits: 0, 1 or 2 | always |
| `pay` | `body` | `meta.body` | strict base64url (no padding, zero trailing bits) | present iff `schema` is not 0 |
| `pay` | `valid_until` | `valid_until` | decimal digits | always |
| `pay` | `payer` | `payer` | `bytes32` | optional, never zero (§3.2) |
| `pay` | `relayer` | `relayer` | `address` text | optional (a hint), never zero (§3.2) |
| both | `family` | `pool.family` | decimal digits | always on anonymous |
| both | `kemVersion` | `pool.kemVersion` | decimal digits | always on anonymous |
| both | `kemPkHash` | `pool.kemPkHash` | `bytes32` | always on anonymous |
| both | `kemPk` | `pool.kemPk` | strict unpadded base64url | always on anonymous |
| both | `k` | `pool.k` | decimal digits | always on anonymous |
| both | `a_k` | `pool.a_k` | strict unpadded base64url | always on anonymous |

Examples: `scaas:avalanche-mainnet/native/receive?to_address=0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed` and
`scaas:scaas-testnet/0x00000000000000000000000000000000000000a1/pay?to=0x…&amount=1000000&salt=0x…&pay_no=0x…&save=0&schema=0&valid_until=1767225600`.

**Why CBOR rather than the SDK's JSON.** The hand-off blob's JSON carries crypto objects as `0x` hex, twice their size. In a QR
that difference is the frame count: an ML-DSA-65 signature with its key data (5,261 bytes) is two QR parts as CBOR byte
strings, three as base64 and four as hex. The SDK keeps its JSON for files and APIs; §4.3 maps the two one to one.

### 4.2 The CBOR subset

RFC 8949 core deterministic encoding (§4.2.1), restricted to: maps with text keys only, sorted by their encoded bytes; unsigned
integers up to 2^64 − 1 in their shortest form; byte strings; text strings of printable ASCII (0x20 to 0x7E); arrays; the two
simple values `true` and `false`. Refused: negative integers, floats, tags, every other simple value (`null` and `undefined`
among them), indefinite lengths, duplicate keys, keys that are not text, text outside printable ASCII, and trailing bytes
after the map. A decoder re-encodes what it read and refuses any difference (`QrNotCanonical`), so every value has one byte
form. Printable ASCII keeps Unicode normalisation out of the core and of the JS reference, and keeps control characters and
bidirectional overrides out of every scanned text.

### 4.3 Envelope and `op`

**Envelope fields** (every kind's own fields, and the parts' framing) are typed by the kind's schema table, fixed when built
and pinned by the vectors (§10), with these types:

| Type | CBOR | Rule |
|---|---|---|
| `bytes32` | byte string of 32 | ids, `chain_uid`, `salt`, `pay_no`, digests, hashes |
| `bytes` | byte string | exactly one crypto object (a signature, a key, a proof, a ciphertext, a pool address) or one opaque value (`PayMeta.body`, at most 1,024 bytes); never several fields packed |
| `uint` | unsigned integer | at most 2^64 − 1 (`chain_id`, `valid_until`, `schema`, frame numbers); the JS reference decodes it as a BigInt |
| `u256` | text of decimal digits | amounts, no sign, no leading zero, at most 2^256 − 1 |
| `address` | text | the family's canonical address form, printable ASCII, at most 128 bytes (EVM: `0x` and 40 lowercase hex digits; Aptos and Sui: `0x` and 64) |
| `text` | text string | short names (`kind`, `slot`, a pin path); at most 64 bytes |
| `bool` | `true` / `false` | `save` |

Every info part carries `kind` and, except `link`, the **chain pair** of [NET-ALL-0025](../../networks/README.md#NET-ALL-0025):
`chain_uid` (`bytes32`) and `chain_id` (`uint`), the latter present exactly when the family's chain profile names a chain id
(`ChainProfile.chain_id`: the EVM, Hedera) and absent elsewhere, where `chain_uid` is the chain's whole identity. A payload is
bound to one chain: a pair that is not the active profile's (either half differing, `chain_id` missing where the profile has one
or present where it has none) is `ChainProfileMismatch` (§9). Avalanche C-Chain and Fuji have distinct chain pairs
([NET-ALL-0022](../../networks/README.md#NET-ALL-0022)), so a request made on one is refused on the other in every form. A `signed-op`'s `op` keeps the blob's own
`chain_uid`, as built; its info part carries the pair beside it, and the two `chain_uid`s must be equal (`ChainProfileMismatch`).

**`op`** (a `signed-op`'s info part) is the hand-off blob, its names byte for byte (camelCase inside `message` and `extra`, as
built), without the signatures that go to slots (§3.3), mapped from its JSON by shape with one closed rule: a JSON string that
matches `^0x([0-9a-f]{2})*$` is a byte string; every other JSON string is a text string; a JSON integer is an unsigned integer;
a JSON boolean is a boolean; objects and arrays are maps and arrays. The SDK writes the blob's hex in lower case; a decimal
`uint256` stays a text string. The format core types nothing inside `op` beyond this shape rule: the struct's field types and
the refusal of a field the struct does not have are `ua-rs`'s, at the digest rebuild (§5.2 (3)), so no second copy of the
struct tables lives in the core. The one exception is the pinnable-path table of §6.1, a data table generated from
`typed_ops.json`.

**Frames are not packed fields.** A signature or bulk part's `data` is a slice of one object's canonical bytes (§5, §6): a
transport frame. Reassembled, it decodes as the typed map it was cut from, or the assembly is refused; no frame is ever read
as a parameter.

<a id="request-parts"></a>
### 4.4 Request parts

**SPECIFIED.** For both request kinds, the map after `SQ ‖ 0x01` is the info map below or a §5.1 frame.
Only frames carry `part`. The following maps are closed. Use §4.2 ordering and §4.3 types. Omit an absent
optional field entirely, including `amount` (a suggested zero is the text `0`). The zero values for digest
construction in §3.2 never supply missing wire fields.

| Map | Fields |
|---|---|
| Info, both kinds | `kind` and `payment` (text), the chain pair, `token` (address; omitted for the native coin and under `listed`), `amount` (u256; optional, but required under `exact` and absent under `listed` on a public `pay-request`, §3.2), `sigs` and the applicable rows below |
| Info, `receive` | `to_ua` (bytes32) or `to_address` (address), optional `pay_no` (bytes32) and `relayer` (address), subject to §3.1 |
| Info, `pay-request` | `to` (bytes32), optional `payer` (bytes32). On the amount-hidden path, for a taxed confidential payment (§3.2), optional `tax_rate_ppm` (uint) or `tax_amount` (u256), never both, and optional `meta` and `valid_until` (uint, non-zero). Only on the public path, require `meta` and `valid_until` (uint) and allow `relayer` (address), `token_policy` (text) and, under `listed`, `tokens` (array), subject to §3.2's token policy |
| `tokens` (info, `listed` only) | 1 to 16 maps, each of `token` (address) and `amount` (u256), both required |
| `meta` | `salt` and `pay_no` (bytes32), `save` (bool), `schema` (uint), `body` (bytes). All five are required. For schema 0 encode an empty byte string (`0x40` in CBOR). The readable URI omits that parameter and decoding restores it. For schemas 1 and 2 require nonempty bytes |
| `pool` (info, anonymous only, required there) | `family`, `kemVersion`, `k` (uint), `kemPkHash` (bytes32), `kemPk`, `a_k` (bytes), and `bundle` only for a PQZ payout. Apply §3's family-specific widths and checks |
| `pool.bundle` | `scope`, `version` (uint), `pqzKeyHash` (bytes32). Include `openKemHash` (bytes32) exactly for the two off-chain scopes, zero when the record has no opening key ([PQP-0115](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0115)). The keys themselves travel in bulk |

**Signature.** `sigs` is an empty map for every `receive` and unsigned `pay-request`. For a signed
`pay-request` its sole key is `payee`, whose value is a map of `digest` (bytes32, §3.2) and `count` (uint,
1–16). Each signature frame has `slot` equal to `payee`. The signer is `to`. The assembled signature object
is the [UASig](../../contracts/accounts.md#CTR-UA-0036) map of `keyData` (bytes), `signature` (bytes) and
`members` (array). Each member is a map of `index` (uint), `sig` (bytes) and `members` (array of maps
containing only `index` and `sig` of the same types). Preserve member order, enforce uint16 indices
and include unused byte strings and arrays as empty values.

**The signature object names no kind** (the SDK's reading, confirmed 2026-12-29). The reader finds the signer's kind
from `to`: over the closed list of signing kinds whose key the object carries in `keyData`, it derives the UA of
`(kind, keyData)` and takes the kind whose UA equals `to`, then verifies the signature under that kind's rule. This is
sound because a UA commits to its kind and its key: two kinds give one UA for one `keyData` only by a collision of
the UA's hash, so at most one kind is found and no signer chooses the rule it is checked by. No kind found (a
`keyData` that derives `to` under none, or a kind that stores its key in the registry and carries none) is a signer
that cannot be checked here: §5.2 (3), shown as unsigned with the Caution, never as verified. Tests: a signature
valid under kind A with `to` derived under kind B refused; an object with an empty `keyData` for a stored-key kind
shown unsigned; the list of kinds tried equal to the kinds `ua-rs` verifies (a kind added to one and not the other
fails).

**Bulk.** The info map has a `bulk` field exactly when `pool.bundle` is present. It is a map of `len` (uint,
encoded bulk object length), `k` (uint, source fragment count under §5.4) and `pins` (map). Each pin's key
is a literal path. Require `pool.bundle.pqzKey` and include `pool.bundle.openKem` exactly when the record
has an opening key. Each value is a map of `len` (uint, raw key length) and
`hash` (bytes32, `keccak256` of those raw bytes). The bulk object is a flat map with exactly the same text
keys and the raw byte strings as values. Check lengths and hashes (§6.1). In the info map, `pool` and
`bundle` are nested maps. Dots are literal only in pin and bulk object keys.

Encode each assembled object as a single §4.2 map without the part prefix. Compute §5.1's `len` and
`crc32` over that encoding before padding. Frame it under §5 with the declared count (`bulk.k` for bulk).
In file and chat order, emit the info part, then the signature frames in ascending `seq`, then the systematic
bulk frames in ascending `seq` when carried in-band.

## 5. Size: the split by meaning

**SPECIFIED** (owner 2026-11-28, [CLI-QR-0004](../../decisions/CLI-QR-0004.md)).

### 5.1 What one QR holds

A QR symbol holds at most 2,953 bytes in byte mode (version 40, level L; 2,331 at M, 1,663 at Q, 1,273 at H). The parts use
level L by default (a screen or a file is not damaged as print is) and the smallest version that holds the part; the export
takes level M as an option (§8.1), and the part counts below then grow. One table frames signature and bulk parts alike:

| Field | Type | Signature part | Bulk part |
|---|---|---|---|
| `part` | text | `sig` | `bulk` |
| `info` | bytes32 | the binding hash (§5.2 (2)) | the same |
| `slot` | text | the signature's slot (§4.4 for requests, §3.3 for operations) | absent |
| `seq` | uint | 1 to `count` | 1 to 2^32 − 1 (above `count`: repair frames) |
| `count` | uint | the slot's parts, as the info part declares | k, the bulk's source fragments |
| `len` | uint | the signature object's length | the bulk object's length |
| `crc32` | uint | CRC-32 of the object | the same |
| `data` | bytes | one fragment | one fragment, or a repair frame |

With the prefix and the key names this header is at most 128 bytes, so a signature part carries up to 2,825 bytes of data at
level L and a bulk frame (version 25, level L, 1,273 bytes) up to 1,140.

### 5.2 The rule

When a payload does not fit one QR, it is split by meaning first, never cut blindly:

1. **The info part is complete and reviewable on its own, and declares the rest.** It holds every named field of the intent:
   the chain pair (§4.3), the contract, the entry, the operation's fields, `valid_until`, the relayer and payer bindings, each slot's
   digest, and for an operation with a proof or ciphertexts their pins (§6). It declares its signature slots with their part
   counts (`sigs`, zero slots for an unsigned payload) and its bulk (`bulk`: length and k). The SDK's `Qr::review_info` gives
   the full `SignReview` from the info part before any other part arrives, its signer and payee rows marked "not verified yet"
   and a pinned field shown by its length and pin. The confirm is offered only on the review of the assembled payload, once
   every declared part is held and checked (for a `signed-op`, the `Prepared` that `Op::import_signed` returns). The info part
   is always one QR. An info part above one QR is `QrInfoTooLarge`. Only a `signed-op` has the hand-off JSON fallback.
2. **Every other part binds to exactly one info part.** It carries `info = keccak256("scaas.qr.info.v1" ‖ canonical bytes of the
   info part)`, its slot, its frame number and its count. Parts are accepted in any scan order: parts that arrive before their
   info part are held under the first `info` seen, within the bounds of §7, until the info part comes. A part whose `info`
   differs from the one held is `QrPartForeign` and is dropped; a second, different info part in one import is
   `QrInfoConflict`; two parts with the same slot and frame number and different bytes, a `count` that differs from the
   declared one, or a frame number outside its range (`QrPartIndex`) refuse the whole import, nothing kept. An import that
   ends with a declared part missing is `QrIncomplete`, naming what is missing. The binding hash is consistency, not
   authentication: anyone who rewrites the info part rewrites it too. What cannot be changed unnoticed is what the
   signatures cover; every review row outside them (`signer`, `signer_kind`, `ids`, the part counts, `bulk_at`) carries the
   source "request" ([CLI-SDK-0035](../../decisions/CLI-SDK-0035.md)).
3. **The scanner never trusts a digest field.** For each slot, the SDK has `ua-rs` rebuild the digest from the info part's
   fields with the signer's own builder and refuses a different `digest` (`QrDigestMismatch`); it then checks the assembled
   signature against what that signer's key really signs, before it offers to submit (`QrSignatureInvalid`):
   - a native key (an EOA, a family's native account): over the rebuilt digest;
   - a derived UA: first `ua-rs` derives the id from the signature's `keyData` and kind and requires it to equal `signer`, then
     verifies over `ua-rs`'s UA message for (the kind, the §3.2 purpose for a request or the operation's purpose (`PURPOSE_METATX` or `PURPOSE_METATX_CANCEL`), the
     profile's registry domain, `signer`, the digest);
   - a UA whose key or kind the registry holds, an `msig` (derived or registered), an ERC-1271 contract account: the kind and
     key are read from the registry through the profile's RPC list ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)), never from
     the payload, then verified as above where `ua-rs` can; where it cannot, the chain's simulation from the payer is the
     check, as the hand-off import states, and the review says which check ran.
   This adds local checks before the import's simulation; it removes none.
4. **Only a signature larger than one QR is chunked.** Its parts are plain numbered chunks of the signature object's canonical
   bytes (the UASig's named fields `keyData`, `signature`, `members`): the fragments of the fountain coder of §5.4 at its
   fragment-length rule with the part maximum, frames 1 to `count` with no repair frames. One coder serves both uses and no
   second framing exists. At most 16 parts a slot and 32 in all. Above that limit refuse with `QrTooLarge`.
   Only a `signed-op` has the hand-off JSON fallback.
5. **The same split in every form.** The PNG set, the animated APNG, the `.scaasqr` file and a live display hold the same
   parts: the info part, then each slot's parts, then the bulk (§8).

### 5.3 Signature parts per signer kind

At level L, with the key data a derived UA carries in its UASig ([CTR-UA-0036](../../contracts/accounts.md#CTR-UA-0036)); a UA
whose key the registry holds sends no key data and needs fewer parts. Key and signature sizes from
[key-schemes.md](../../networks/key-schemes.md) and FIPS 204 / 205; the counts hold with headroom for the 128-byte header.

| Signer kind | Signature + key data | Parts at the default maximum (2,825 B) | At a 1,140 B maximum |
|---|---|---|---|
| EOA secp256k1, ed25519, P-256, BIP-340 | 64 to 130 B | 1 | 1 |
| WebAuthn (assertion capped at 1,024 B of `authData` and `clientDataJSON`) | ≤ about 1,200 B | 1 | 2 |
| `fndsa512` | ≤ 752 + 897 B | 1 | 2 |
| `mldsa44` | 2,420 + 1,312 = 3,732 B | 2 | 4 |
| `fndsa1024` | ≤ 1,462 + 1,793 B | 2 | 3 |
| `mldsa65` | 3,309 + 1,952 = 5,261 B | 2 | 5 |
| `mldsa87` | 4,627 + 2,592 = 7,219 B | 3 | 7 |
| `slhdsa128s` | 7,856 + 32 = 7,888 B | 3 | 7 |
| `msig` | the members' signatures together | as their sum, subject to §5.2 (4) | — |

A PQZ entry signed by an `mldsa65` holder has two slots (`auth` and `pqzAuth`), so four signature parts at the default.

### 5.4 Numbered chunks or a fountain code

**Recommendation, adopted in this frame: plain numbered chunks for signatures; the fountain code only for bulk.** A signature
takes at most 16 parts and usually 2 or 3; a looping display shows each again within a second or two, so a missed frame costs
one loop, and a printed set has only the chunks. A fountain code earns its place where the frame count is tens (§6).

**The coder.** The fountain algorithm of the Uniform Resources specification (Blockchain Commons BCR-2020-005, multipart UR):
a systematic Luby transform, frames 1 to k being the source fragments themselves; the fragment length by its
`findNominalFragmentLength` (the fewest fragments no longer than the part maximum, all of one length ⌈len / k⌉, the last padded
with zeros and cut back to `len` on assembly); frames above k mixing fragments chosen by Xoshiro256** seeded from SHA-256 of
the frame number and the object's CRC-32, the degree drawn with weights 1/i. It is pinned by the vectors (§10), the
algorithm's published reference cases among them, and by rows at k = 72 with frame numbers near 2^32, so the JS reference and
Rust on native and `wasm32` draw the same choices. CRC-32 is the coder's seed and an early error signal, not integrity: one
frame with the right `info` and wrong data spoils the reduction, and the result then fails its CRC-32, its pins (bulk) or its
signature check (signature); the import is refused by name (`QrBulkMismatch`, `QrSignatureInvalid`) and the user scans again,
with no automatic retry loop.

Only the algorithm is taken: the UR text form (bytewords, the `ur:` scheme, UR CBOR types) is not, because bytewords cost
about 37 % more QR capacity than byte mode and the UR registry types mean nothing outside SCaaS. RaptorQ (RFC 6330) was set
aside: a larger implementation for gains that matter only above hundreds of frames, and IETF IPR declarations against it.
The LT code's own patents were filed in 1998 to 2002; no live claim is known to the authors, which is not a legal opinion.

## 6. Proofs and ciphertexts

**SPECIFIED** (owner ruling 2026-11-28, §12 Q7), built with the crate; the rule below
([CLI-QR-0005](../../decisions/CLI-QR-0005.md)). A `signed-op` whose operation carries a zero-knowledge proof or ciphertexts (a PQZ
or a Zether operation) is the funds' owner's: **the owner's client makes the proof and signs**, holding the keys; the partner
who scans it only relays and pays the gas. The partner computes nothing secret, holds no key of the owner's and decrypts
nothing (§9).

**The confidential import** (owner Q7; PQZ and Zether apart, each by its own structs). Importable for scan and submit only, by
`Op::import_signed` with the checks of §3.3 as built, which for a confidential kind read:

- **Relayer:** the signer's choice, unbound by default (`MODE_RESTRICT_RELAYER` clear) or bound; the scanner submits an unbound
  operation or one bound to its own payer address; one bound to another relayer (a named gateway) is `ImportRelayerBound` at the
  scanner and is that relayer's to import.
- **Fee:** 0 only (`ImportFeeRefused`); a fee-bearing relay has no QR form (§3.3).
- **Payee:** the check reads `to` or `payment.to`, and no confidential struct has either (they name `args.toUA`, `yTo`,
  `recipient`), so no payee check runs: the scanner sponsors the gas of an operation whose recipient it does not check, which
  the fixed review line says (§9).
- **Cost:** under the profile's self-relay cap (§3.3: `Limits::max_cost` with `max_gas` on the EVM, `Limits::max_native_cost`
  on another family, no row: `FeeAboveCap`). This is the cap the ruling names.
- **Front-running:** an unbound operation may be landed first by anyone who holds it, the partner included; the scanner's relay
  then reverts at the nonce and costs it the gas of a failed transaction of that size (a residual, §11). The review of an unbound
  confidential import says "not bound to you: another party may submit it first, and your gas for the failed transaction is then
  lost"; a scanner that wants none asks the signer to bind the operation to its payer address, or declines an unbound one.
- **Bounds:** the SDK's JSON cap for a hand-off blob rises from 256 KiB to 1 MiB when this is built (the largest PQZH transfer of
  the vectors, as hex in JSON, fits it).

**No hidden amount in a signed operation** (Q7, narrowed by the owner 2026-12-16). No part of a confidential
`signed-op` may state or claim the hidden amount. Refuse an added envelope `amount` with `QrFieldUnknown`.
A payee-signed request remains a request under [§3](#payment-requests). The public fields of the signed
confidential struct stay as signed, since the digest is rebuilt from them, and are shown as that
operation's public fields, never as the hidden amount: an unshield's `amount` and `recipient` (and an unwrap's `amount` and
`minOut`), `shieldIn`, `decoyFee`, `fee`, `beneficiaryUA`. The review's fixed line (§9) says which of them the operation
carries.

### 6.1 Pins in the info part

**PQZ request keys (SPECIFIED).** Only [§4.4's key paths](#request-parts) may be pinned in a request.
Keep the payment `kemPk` in the info part. Check the assembled keys against both the transport pins and PQP-0092's
own key hashes before use. Missing or oversized keys never turn a payout request into a note-only request.

The large `bytes` fields of the signed struct stay out of the info part, which carries for each its path (text, e.g. `proof`,
`args.legs.0.v`), its length and its `keccak256`; the field itself is absent from `op`. Which paths may be pinned is fixed per struct by a table generated from
`typed_ops.json`, compiled into the format core and read by the JS reference: for `UAPqzTransferSingle` `proof`, `accHint`,
`args.u`, `args.vTo`, `args.vFrom`, `args.vAuditor`, `args.uFrom`, `args.sealedMemo`, each opening's `mlkemCt` and
`sealedSeed`; for `UAZetherTransferSingle` and its siblings `proof`; and so on for each confidential struct. A pinnable path
is always pinned; any other pin (a call's `data`, a memo the review decodes), a duplicate path, a pin of length 0 or pins whose
lengths sum above the bulk bound is `QrPinRefused`, before any fetch or allocation.

EIP-712 encodes a dynamic `bytes` field as the keccak-256 of its bytes, also inside `bytes[]` and inside arrays of structs, so
`ua-rs` rebuilds each digest from the info part alone. That builder input ("this field by its hash", PLANNED in `ua-rs`) exists
only on a digest-rebuild call that returns a digest and cannot sign: `sign_typed` under every `Expect` refuses it, and one test
proves the refusal, so no caller obtains a signature over a proof or ciphertext the signer never held. The bulk object is one
map of exactly the pinned fields; on arrival each field's `keccak256` must equal its pin, every pin must be filled and no other
field may appear (`QrBulkMismatch`, `QrBulkMissing`). A family whose signed message holds such a field in full, not by its
hash, has no pinned form: its operation goes as the hand-off blob's JSON file.

The pins are integrity checks; proofs and ciphertexts are public data that land in calldata and contract state anyway (never
lose ciphertext: the contract keeps every ciphertext in state as before; this transport changes nothing on chain).

### 6.2 Size classes

The bulk object is cut into fragments of at most 1,140 bytes (§5.1). Frame counts are for the bulk alone; the info and
signature parts come first.

| Class | Bulk | Form | Bound |
|---|---|---|---|
| (a) | none | info part and signature parts (§5) | — |
| (b) | `len` ≤ 82,080 B (k ≤ 72) | animated: frames 1 to k systematic, then repair frames; a PNG set holds the k systematic frames | k ≤ 72 (owner, §12 Q1) |
| (c) | above (b), or by choice | the info part pins the bulk; the bulk travels by another channel (§6.4) | the import's bound (§7) |

### 6.3 Zether and PQZ, apart

Estimates, not measurements, at 5 frames a second: with every frame read, k frames suffice. With frames missed, the 1/i degree
distribution resolves the last missing fragments slowly, so a second loop of systematic frames often finishes first; the
figures below assume about 1.3 · k frames shown and stay estimates until the simulation and the scan measurement of §11, which
run before the build fixes the timing (Q1 ruled the bound, k ≤ 72).

**Zether** (classical, BLS12-381; sizes from `clients/zether-prover/vectors/`). The signed struct's points are small and stay in
the info part (`ZetherSingle` 880 B, `ZetherMulti` with decoys 2,233 B); the proof is the bulk.

| Operation | Proof | k | Frames shown | Time at 5 fps |
|---|---|---|---|---|
| unshield (burn) | 2,816 B | 3 | 3 to 4 | about 1 s |
| single transfer | 5,888 B | 6 | 6 to 8 | 1 to 2 s |
| multi transfer (with auditor) | 11,936 B | 11 | 11 to 15 | 2 to 3 s |

A `ZetherMulti` info part with many legs can exceed one QR (`QrInfoTooLarge`); such a transfer goes as a file.

**PQZ** (post-quantum; sizes from [pq-zero-knowledge.md](../../contracts/pq-zero-knowledge.md)). A ciphertext is 16,512 B at
`n2048-kmax1024` (18,560 / 20,608 / 22,656 B at the other sets), a transfer proof 42,762 B in PQZL and about 231 KB in PQZH; a
PQZL transfer is about 77 KB of calldata, nearly all of it proof and ciphertexts.

| Operation | Bulk | k | Frames shown | Time at 5 fps | Class |
|---|---|---|---|---|---|
| PQZL transfer, `n2048-kmax1024` | about 77 KB | about 68 | 68 to 89 | 14 to 18 s | (b) |
| PQZL transfer, larger sets | about 80 to 90 KB | 71 to 79 | — | — | (b) or (c) by set |
| PQZH transfer | about 264 KB | about 232 | — | about 60 s | (c) |
| multi-leg PQZ transfer | at least 16,640 B of calldata more per leg | grows | — | — | (c) |

A transfer whose blob with its bulk exceeds the import's JSON cap (§6, §7) has no import at all: the import refuses it by its
bound, whatever channel carried the bulk. The class follows the measured size of the operation at hand, not its name: one rule on every chain and every set.

### 6.4 Above the bound: the bulk by another channel

For class (c), the QR forms carry the info part and the signature parts only; the bulk goes as the exported bulk file
(`.scaasbulk`, §8.1; the CLI's `--bulk <file>`), or as an attachment in a PqChat or Matrix conversation. Integrity is the pins
alone, whatever the channel: a bulk that does not match is refused, and the operation stays reviewable (and refusable) from the
info part while its bulk is missing. The Arweave store is PLANNED as a channel: it needs an unsealed public upload and a read
checked by the pins in the SDK (today's calls seal an app core's file and check SHA-256, [CLI-SDK-0021](../../clients/scaas-sdk.md)),
the operator payer for objects above 64 KiB, and a fetch only on the user's action, bounded by the pinned lengths while it
streams; until then the info part names no locator, never an `http` URL. A bulk put on a public store is public before the
operation lands, and with an unbound relayer the info part plus that bulk lets anyone land it. The relayer stays the signer's
choice, unbound by default (owner Q7): the review of an unbound class (c) operation says so and offers the binding to the
partner's payer address. A node endpoint serving bulk by hash is not part of this frame (§12 Q4). No channel ever carries a
secret, because no payload holds one (§3.5).

## 7. Decode bounds

**SPECIFIED** ([CLI-QR-0003](../../decisions/CLI-QR-0003.md)). Every decode is bounded by length and by depth before it allocates,
and every refusal is named (§13):

| Input | Bound |
|---|---|
| One part's canonical bytes | 2,953 B (one QR at version 40, level L) |
| One URI line, either form | 3,944 characters (`scaas:` and the base64url of 2,953 B), checked before parsing; a readable text at most 10 parameters, each value within its field's bound before it is decoded |
| CBOR nesting | depth 9 (the hand-off blob's 8, under the envelope); at most 64 entries a map, 256 elements an array |
| Strings | `text` 64 B, `address` 128 B, `PayMeta.body` 1,024 B, `u256` at most 2^256 − 1 |
| Signature parts | at most 16 a slot, 32 in all |
| Bulk | `len` ≤ 82,080 B and k ≤ 72 in QR form, checked on the first frame; a `.scaasbulk` file at most 512 KiB (its bytes as hex in the blob's JSON fill the 1 MiB cap of §6), and the assembled blob within the hand-off import's JSON cap (1 MiB once §6 is built; 256 KiB until then), whichever refuses first |
| Fountain frames held | at most 2 · k + 16 per payload; frame numbers below 2^32 |
| Parts held | one payload at a time; a foreign part is dropped, not queued |
| `.scaasqr` file | 512 KiB, at most 128 lines; one trailing CR a line is ignored, empty lines skipped, a byte-order mark refused |
| Images | 8,192 px a side and 64 MiB decoded, counted in the file's colour type, one frame at a time (frames never held together); at most 256 frames and 128 files per import, all files together |

Unknown or missing fields, a wrong type, a non-canonical encoding and trailing bytes are refused. A payload that exceeds a QR
bound (an info part above one QR, a signature above its parts) has no QR or `.scaasqr` form. A `signed-op` can still
travel as the hand-off blob's JSON within its own bounds. The format core has one fuzz target over every decode path (§11).

## 8. Export and import

**SPECIFIED** for the forms; the camera PLANNED with scaas-app ([CLI-QR-0006](../../decisions/CLI-QR-0006.md)).

### 8.1 Export forms

| Form | Payload | Content |
|---|---|---|
| PNG, SVG | one QR (an info part alone) | the symbol, dark modules on a light background in every theme, a quiet zone of 4 modules; PNG at 8 px a module by default |
| Numbered PNG set | several parts | one PNG per part, named `<stem>-00-info.png`, `<stem>-<slot>-01-of-02.png`, `<stem>-bulk-001-of-068.png` (the k systematic bulk frames only) |
| Animated APNG | several parts | the frame order and timing below |
| `.scaasqr` text | any that fits the QR bounds | UTF-8, one base64url `scaas:` URI per line (§4.1; never a readable line): the info part first, then each slot's parts, then the k systematic bulk parts |
| `.scaasbulk` | class (c) bulk | the bulk object's canonical bytes |
| Readable URI | a payload with a readable form (§4.1), else `QrNoReadableForm` | text only: one line, to stdout or `<stem>-uri.txt` |
| EIP-681 URI | a `receive` the export below takes, else `QrEip681Refused` | the `ethereum:` text, to stdout or `<stem>-eip681.txt`, and one symbol `<stem>-eip681.png` / `.svg` holding that text |

Options: level L (default) or M, the largest part (the default fits one QR; a smaller one, down to 1,140 bytes, cuts a
signature into more, smaller symbols within the caps of §5.2 (4)), the module size, the frame rate (2 to 10 frames a second).
GIF is not offered: APNG is lossless, and a viewer that cannot animate it shows its first frame, which is the info part and
complete for review. Exported files are created readable by their owner only; the export of a `signed-op` says "whoever holds
this can submit it until <time>". Both URI forms and the EIP-681 text are public clear text once shared (chat history, link
previews, the platform's deep-link log, shell history; the base64url form only takes a decode): the export says so when
`amount`, `pay_no`, `payer` or `body` is present, and the CLI writes a text form only to `--out` or to stdout on the user's flag.

**APNG frame order and timing** (owner 2026-11-28): frame 1 is the info part, shown 1,000 ms; then each slot's parts in order;
then, for class (b), the bulk frames 1 to k and ⌈k/2⌉ repair frames from k + 1; a frame above version 30 is shown 500 ms and
every other frame 200 ms (5 frames a second), until the measurement of §11 fixes them; the animation loops without end. A
live display (scaas-app, the TUI) keeps the order and timing, but its repair frames keep their numbers rising from loop to
loop, so each loop brings new ones.

**EIP-681 export (owner 2026-11-28; SPECIFIED, built with the crate).** For a `receive` only, to an EVM `to_address` (never a
`to_ua`, never a `pay_no`, never a `relayer`), whose chain pair is the active profile's, in the native coin or a token the
profile lists with the kind plain ERC-20 (the profile's token kind decides; a token it does not list, and every other kind, a
taxed, regulated, hybrid or confidential one among them, is refused), the user may also export an EIP-681 URI for other wallets:

- native coin: `ethereum:<to_address>@<chainId>?value=<amount>`, or `ethereum:<to_address>@<chainId>` without an `amount`;
- plain ERC-20: `ethereum:<token>@<chainId>/transfer?address=<to_address>&uint256=<amount>`; without an `amount` it is refused;
- `<chainId>` is the pair's `chain_id` in decimal, `<amount>` the smallest unit as digits only, every address in its EIP-55
  checksum case (the canonical payload keeps lower case, §4.3).

It is labelled on screen, in the file name and in the image's caption where the export has one as "for other wallets: no UA,
no payment reference, the payee reconciles it itself; only on <chain name> (chain id <n>): a wallet that ignores the chain id
may pay on another chain". Any other payload is refused for this export (`QrEip681Refused`). Its symbol holds the `ethereum:`
text as one byte-mode segment of ASCII, the one symbol that does not carry canonical bytes (§4.1); a SCaaS scanner that reads it
refuses it as any foreign text.

**Foreign text on import.** Import reads `scaas:` only. A text with any other URI scheme, an EIP-681 URI included, is
`QrNotScaas`, never mapped; any other content without the `SQ` magic is `QrMalformed`. A refused foreign text is shown inert
(never a link, never opened), escaped under the front-end's outside-text rule and cut to 128 characters.

### 8.2 Import sources

From a `.scaasqr` file or pasted lines (in any order); from one or more image files (PNG, JPEG, the frames of an APNG, a
numbered set); from a camera (scaas-app, live frames); from a `scaas:` URI the platform opens. A readable URI (§4.1) is taken
by paste (the TUI's and the CLI's `-` included) and from a link the platform opens, never as a `.scaasqr` line (there it is
`QrMalformed`); scaas-app's
default build reads a native-address `receive` in it too. Each import records its source,
set by the front-end's flow; the source matters only for `link` (§3.4). An import ends in a review (§9), never in a signature.

### 8.3 Files

A `signed-op` with no QR form (§7) travels as the hand-off blob's JSON file only. A class (c) bulk is the `.scaasbulk` file beside
the `.scaasqr`.

### 8.4 scaas-app

**PLANNED** with scaas-app. The camera hands live frames to the image layer's decoder (native, or `wasm32` in the web and
extension front-ends); a platform reader that returns only text mangles byte mode and is not used. The default build (no SDK)
handles `receive` as §3.1 states; the `scaas` build adds the other kinds.

### 8.5 TUI

**PLANNED** for the TUI's next round, its screens and timer added to the TUI spec then
([CLI-TUI-0001](../../clients/scaas-tui.md#CLI-TUI-0001): the TUI stays a thin front-end). The TUI draws a symbol with Unicode half
blocks (`▀`, `▄`, `█` and space: two module rows a character row, one module a column), dark on light, in colour mode only; a
version v symbol needs 25 + 4v columns and ⌈(25 + 4v) / 2⌉ rows with its quiet zone. At 80 × 24 that is version 5 at most (106
bytes), at 120 × 40 about version 12 (367 bytes, a few rows left for the screen's own lines): a `receive` fits the larger size; a `signed-op` needs a terminal of about 85
× 43 for its info part and the largest-part option for its signatures, or the export. In monochrome and ASCII modes the TUI
cannot set the background, so it offers the export instead of drawing (`QrTerminalTooSmall` names both causes). Several parts
animate in the order and timing of §8.1, on a timer of their own beside the TUI's one-second tick. Import is by paste (one or
more `scaas:` lines) or by a file path; export as §8.1. Every scanned text is drawn under the TUI's outside-text rule
(CLI-TUI-0005).

### 8.6 CLI

**SPECIFIED** ([CLI-SDK-0017](../../clients/scaas-cli.md#CLI-SDK-0017): one command per SDK call, named flags, `--json`, the confirm
classes). A scanned payload never reaches a signature or a submit inside a `qr` command, so `--yes` can never pay or submit what
a file states:

| Command | SDK call | Does | Confirm class |
|---|---|---|---|
| `scaas qr receive` | `Qr::receive` | writes a `receive` payload (`.scaasqr`) from named flags | none |
| `scaas qr pay-request` | `Qr::pay_request` | writes an unsigned `pay-request` payload from named flags | none |
| `scaas qr sign-request` | `Qr::sign_pay_request` | shows the request's review, then signs it as the payee | `sign` |
| `scaas qr hand-off` | `Qr::from_hand_off` | wraps a blob from `op hand-off` into a `signed-op` payload | none |
| `scaas qr export` | the image layer; `Qr::readable_uri`, `Qr::eip681` | writes a payload `--format png`, `svg`, `apng`, `png-set`, `text` (`.scaasqr`), `uri` (the readable form, §4.1) or `eip681` (§8.1), `--out <path>`; a payload without the form asked is refused by name (`QrNoReadableForm`, `QrEip681Refused`) | none |
| `scaas qr show` | the image layer | draws a payload in the terminal (the TUI's renderer; `--ascii`, `--frame <n>`) | none |
| `scaas qr import` | `Qr::assemble`, `Qr::review_info` | reads `.scaasqr` files, images or `-` (and `--bulk <file>`), assembles and checks, prints the review, writes the object: the blob JSON for `op import-signed`, or the request's named fields for the payment command, which keep their own confirm | none |

On the public path a `pay-request`'s (or a `receive`'s) `relayer` is a hint (§3.2): unbound, the default, the payment goes by the payer's own
submit path or as a hand-off any relayer may land; only when the payer chose in the review to bind it to the hint is it a
hand-off (`op hand-off`, class `sign`) given to that relayer, the payee when it self-relays. Every scanned text in the CLI's output is escaped as the CLI escapes outside text. `link` has no CLI import.

## 9. Safety on scan

**SPECIFIED** ([CLI-QR-0007](../../decisions/CLI-QR-0007.md)). A scanned payload is untrusted data from whoever made it.

- **Bounded decode** (§7) before anything else; no part is acted on alone, and a review once open is frozen: its confirm is
  bound to its info hash, and a new info part from any source (a second QR in view, a deep link) is refused or starts a
  separate import only after the user leaves the review.
- **Never sign on scan.** A scan ends in the SDK's review (`SignReview`, [CLI-SDK-0035](../../decisions/CLI-SDK-0035.md)) and the
  quote: the chain, the contract (listed or not), the entry, the amounts, the payee, the payer that pays the gas, the relayer
  binding, `valid_until` (with the time left), the fee, the signer and what was checked of it, for a hand-off that it was
  handed off and to whom it is bound, and for a public payment with `PayMeta`, `pay_no`, `save` (with its storage cost), `schema` and `body`. Any
  signature (the payer's `UAMetaTransfer`, the scanner's native transaction for a self-relay) is made only on the user's
  confirm of the assembled payload's review ([CLI-SDK-0036](../../decisions/CLI-SDK-0036.md)), and a fresh quote above the reviewed
  one asks again ([CLI-PQV-0018](../../clients/pqvault-core.md#CLI-PQV-0018)).
- **Mismatches.** A chain pair that is not the active profile's (§4.3): refused (`ChainProfileMismatch`). A `signed-op` contract that is not
  a listed token of the profile: refused (the import's `ChainProfileMismatch`). A `receive` or `pay-request` token that is not
  listed: a Caution with the address, and the user decides (under `listed`, one Caution per unlisted row's token,
  naming its address). A `pay-request` that names a `payer` other than the scanning account:
  `QrPayerMismatch`.
- **Expiry.** `valid_until` shown where present. A public `pay-request` less than 120 s ahead of now is `QrExpired`, a `signed-op` the import's
  `ImportExpired`. For a public `pay-request`, the payer's `validUntil` is the smaller of the
  request's and now + the client's cap for a QR payment (10 minutes by default), and a request beyond the cap carries a
  Caution, not a copied expiry. A `signed-op` whose `valid_until` exceeds the lane horizon on a family that prunes lane state
  is refused as clientkeys refuses it ([CTR-MTX-0004](../../contracts/metatx.md#CTR-MTX-0004)).
- **Replay.** The contracts' rules hold: a signature runs at most once (its lane nonce), and a scanned `signed-op` already
  consumed is `ImportConsumed`. A public `pay-request` may be paid several times (owner 2026-12-16,
  [CLI-QR-0002](../../decisions/CLI-QR-0002.md)): the contract and the receiver never interfere with several payments of
  one request, and the payer's client only limits accidental duplicates. Nothing forces a lane
  ([CTR-MTX-0010](../../contracts/metatx.md#per-payment-lane), owner 2026-12-16): the client chooses the lane and nonce
  when it prepares the payment and shows them in the review, never taking a lane or nonce from a server (controller
  call). The first payment goes on `payLane(entryRef)` at nonce 0. A further payment (a top-up, or a payment in another
  allowed token) takes its own explicit confirmation and another lane at nonce 0, and lands beside a payment still
  pending; the review then names the pending one. It is offered only where the token's pay-meta entry accepts another
  lane, which the client reads from the chain profile's per-family capability `pay_meta_any_lane`
  ([NET-ALL-0024](../../networks/README.md#NET-ALL-0024); true on the EVM;
  false on every other family until its `ua-<family>` round sets it, PLANNED); where it is false the review offers no
  further payment and says why (controller call). For a `bls12381-multi` group the further payment's lane is a named
  input of the prepared request that the coordinator gives every member (controller call). One confirmation yields one
  signed payment: a resend or retry of it (another gateway, a restart, a hand-off sent again, a hung screen's second
  tap) reuses the same signed bytes, lane and nonce included, so at most one copy settles. No nonce is read to choose or
  check the lane; the SDK's freshness check still reads the prepared lane's nonce before signing
  ([CLI-SDK-0008](../../clients/scaas-sdk.md#CLI-SDK-0008)): a used lane is `PreparedStale`, nothing signed, and the
  client offers another lane only where `pay_meta_any_lane` holds, as a further payment with its own explicit
  confirmation, its review saying the lane was already used and naming the earlier payment or cancel where the client
  holds it (re-review 9, RR9-4). The verdict is per confirmation: it holds, for each attempt the client signed for it
  (the original and, after a silent bound relayer, its unbound fallback, §3.2), the attempt's canonical operation
  digest, which the client reproduces ([NODE-LANE-0006](../../node/submit-lanes.md#NODE-LANE-0006)), not the hash it
  signed where the two differ (native Soroban signs the host authorization hash and the contract emits its op digest,
  [NET-SOR-0016](../../networks/soroban.md#NET-SOR-0016)). It is paid once any attempt ends `Landed` under
  [CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018), the decisive read at the final block; an executed event seen
  before that, on the node's feed or a non-decisive endpoint, is shown as pending. It is not paid once every attempt
  has ended without its executed event, `Consumed` or `Expired` under CLI-SDK-0018 (the lane used by other bytes, a
  collision with another device's payment being one possible cause and the user's cancel another, or the bound
  passed); a node's `consumed` ([NODE-LANE-0009](../../node/submit-lanes.md#NODE-LANE-0009)) before that is shown as
  pending, and no replacement payment is offered for it; the user's own further payment stays allowed. It is never
  matched by lane, which a settlement does not carry (re-review 9, RR9-1; re-review 10, RR10-1 to RR10-3; re-review 11,
  RR11-1 to RR11-3, F11-1, F11-2). Only a new explicit confirmation pays again, never an automatic re-sign (controller call): after `Consumed` on another lane, after `Expired` on the same unspent lane too (re-review 12, F12-2). A later scan of the request by the same payer account shows the
  information line "paid N times, last on <date>", with no Caution and no block: N counts every finalized
  `UAPaymentSettled` with this payer, payee and `entryRef`, whether or not this device's history holds it, over the
  tokens the policy allows (`exact`: its token; `listed`: each row's; `free`: the tokens of the client's own history and
  the chain profile's listed tokens), never a lane nonce, so a cancelled nonce counts nothing (controller call);
  `<date>` is the block time of the last counted settlement; with N = 0 the line is not shown, and while the client's
  read of the settlements is incomplete (a restore still scanning, a node failed) it reads "paid at least N times"
  (re-review 8, PR-36, Opus PR-31); under `free` it always reads "paid at least N times", since a settlement in a token
  outside both sets can be missed (re-review 9, RR9-7). A payment still pending is shown as pending beside the count.
  SPECIFIED: the built signers and the SDK's `prepare_pay` sign the first payment on `payLane(entryRef)` at nonce 0;
  another lane for a further payment is a later code task (`TODO.md`, "Recorded, not scheduled": "Pay-request lanes,
  code"; re-review 9, RR9-10). On NEAR, Algorand, Sui, Aptos, Soroban, Solana, TON and Cosmos, whose pay-meta
  entries fix `payLane(pay_ref)` at nonce 0, a further payment waits for the family's round (PLANNED, each family's
  pay-meta row; the EVM contract is unchanged). The review never
  calls the request itself paid, which is the payee's to decide (Q2); a request
  re-shown with another `salt` is a new payment, and so is every scan of a `receive` with `pay_no`, with no Caution or
  notice for an earlier payment of that number ([§3.1](#receive-payments-not-deduplicated), owner 2026-12-16). A `receive` carries no signature and replays nothing.
- **No decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). Nothing in a scanned payload, or in a bulk its
  pins admitted, is ever decrypted, trial-decrypted or opened by the scanner: not a PQZ or Zether ciphertext, not a sealed
  opening, not an encrypted `PayMeta` body (which a QR cannot carry, §3.2). The review of a scanned confidential `signed-op` shows the
  fixed line "amount hidden: you pay <quote>, and this client cannot tell whether you receive anything" (owner Q7), followed by
  the names of the public fields the signed struct carries, each shown as a signed row (§6: an unshield's `amount` and
  `recipient`, `shieldIn`, `decoyFee`, `fee`), and for an unbound operation the front-running line of §6; it shows nothing else
  of the hidden amount. A recipient learns what it received from its own balance in contract state, by its ordinary wallet
  path, never from the QR's bytes.
- **Requests.** Apply [§3](#payment-requests) to both request kinds, including a payee-signed request.
  A payment KEM public key serves only the corresponding pool family. A QR never carries an opening, a blinding, a secret key, a seed or sender randomness (§3.5).
- **Outside text.** Every text of a scanned payload is printable ASCII (§4.2) and is drawn under the front-end's outside-text
  rule (the TUI's CLI-TUI-0005, the CLI's escaping).
- **Deep links and relays.** A `scaas:` URI opened by the platform only starts an import, the same as a paste. No payload holds
  a secret, so no relay, deep link or message can leak one; `link` is refused from every source but its own flow's camera
  (§3.4).

## 10. Vectors

**PLANNED** but for the `pay-request`'s rows, which are BUILT ([CLI-QR-0008](../../decisions/CLI-QR-0008.md)). The byte format changes everywhere at once: clientkeys holds the JS
reference of the format core and generates `smartcontracts/vectors/qr/`; `scaas-qr`'s tests and the SDK's QR and import tests
read the same rows, and `--check` regenerates and compares. Every negative row stands beside its positive control and changes
one thing.

| File | Rows |
|---|---|
| `chain_keys.json` | the chain-key table version the vectors use (§4.1), its EVM rows equal to `chain-uids.json`'s; the readers load it, never their own table |
| `receive.json` | public requests to a UA id and a native address (EVM, Sui, and Solana with its base58 case kept); with and without `amount`, `pay_no`, `token`, `relayer` in the combinations §3.1 permits: canonical hex, the base64url URI and the readable URI of each (a row with no readable form says so); the same `receive` on `avalanche-mainnet` and `avalanche-testnet`: two byte forms, two texts |
| `pay_request.json` | public requests, unsigned and payee-signed, each with and without `payer` and with and without a `relayer` hint: the `PaymentRequest` digest of each (§3.2, including `hasAmount`); `entryRef` equal to the metatx vectors' `metaPayId` for the same `PayMeta`; the payer's `UAMetaTransfer` digest for a request with a non-zero hint, unbound (both mode bits clear, built once with the hint copied into a message `relayer` and once with zero: one digest, equal to the digest of a request without a hint) and bound (`MODE_RESTRICT_RELAYER`, `relayer` = the hint: another digest); the readable URI of every unsigned `exact` row whose texts §4.1 allows, `QrNoReadableForm` for one whose token text is outside the set (a Move type with `::`; re-review 8, PR-37), and for an unsigned `listed` or `free` row the note that it has none (`QrNoReadableForm`); one row on a v1 family |
| `receive.json`, `pay_request.json` on all paths | For each of Zether and PQZ, use the same token on the public, amount-hidden and anonymous paths. For each path test omission, zero and a positive suggestion. Pin the named fields, canonical parts and both URI forms where available. For `pay-request` cover unsigned and signed forms with distinct digests for omission and zero. Apply the codec and delivery tests below. |
| `eip681.json` | native with and without `amount`, a plain ERC-20 with `amount`, each as exact text in EIP-55 case and as the symbol's bytes |
| `signed_op.json` | a secp256k1 transfer (info + 1 signature part); **an `mldsa65` derived-UA payment: info part + 2 signature parts**; an `slhdsa128s` op (3 parts); the `mldsa65` payment at a 1,140-byte maximum (5 parts); a byte string with a digit run and Shift-JIS-shaped pairs; each assembled from every order of its parts; a confidential transfer unbound and one bound to the scanner, and an unshield, each with its review rows (the fixed line, the public signed fields, the front-running line when unbound) |
| `bulk.json` | a Zether single transfer (k = 6, systematic and the first repair frames); a PQZL transfer at `n2048-kmax1024` (k ≈ 68) with repair frames and a decode from a mixed subset; a class (c) row (pins only, the bulk file beside it); a digest rebuilt from pins for `UAPqzTransfer` (`bytes[]`, `bytes` in a struct array) equal to the full struct's digest in `typed_ops.json` |
| `link.json` | one `LinkSession` offer |
| `fountain.json` | the UR fountain algorithm's published reference cases; k = 72 with frame numbers near 2^32 |
| `negative.json` | one row per refusal of §13 that bytes can show: each refused major type (negative integer, float, tag, `null`, indefinite length, a non-text key, non-ASCII text, trailing bytes), unsorted keys, a non-shortest integer, a duplicate key, an unknown field, a missing field, a wrong type, `u256` with a leading zero or above 2^256 − 1, an uppercase EVM address, depth 10, a map of 65, an array of 257, a text of 65 B, prefix `0x02` and wrong magic, an unknown kind, the URI forms (padding, non-zero trailing bits, `+` or `/`, upper-case scheme, 3,945 characters), an oversized part, an info part above one QR, a foreign part, a second info part, a conflicting part, a count mismatch, a frame number out of range, an incomplete set, 17 parts in a slot, k = 73, a digest mismatch, a flipped signature byte with the digest equal, a signature valid for the bare digest but not for the UA message, a key that does not derive `signer`, a payee signature by another id than `to`, a payee signature over the request with its relayer hint swapped, an explicit zero `payer` and an explicit zero `relayer`, a pin at a path that may not be pinned, a bulk pin mismatch, a missing bulk field, a schema 3 body, a v1-family `pay_no`, an expired request, a stale link offer, another chain, the Fuji `receive` under the C-Chain profile and the reverse (in both URI forms and as bytes), `chain_id` missing on an EVM payload, a `pay-request` for another payer, a `link` from text; the readable form: an unknown, duplicated and out-of-order parameter, upper-case hex, a leading zero in `amount` and `valid_until`, `+`, a `%` escape, an empty value, padding in `body`, both `to_ua` and `to_address`, `save=2`, an unknown `<kind>`, an unknown chain key, `…/native/pay`, upper-case scheme, a readable line in a `.scaasqr` file; `QrNoReadableForm` for a signed request, a `signed-op`, a `link`, a request with bulk, an unsigned `listed` and an unsigned `free` request, and a token text outside the set; a readable `pay` without `amount` (`QrMalformed`), a readable `pay-hidden` and `pay-anonymous` without it accepted, the control; `QrEip681Refused` for a `to_ua`, a `pay_no`, a `relayer`, a confidential token, an unlisted token, a listed token of another kind, an ERC-20 without `amount`, a non-EVM chain and a pair that is not the active profile's; `QrNotScaas` for an `ethereum:` text and a foreign text longer than 128 characters (shown cut); a confidential `signed-op` whose envelope adds an `amount` field (`QrFieldUnknown`); `QrPayeeFeeRefused` for a `pay-request` envelope holding `fee_paid_by_payee`, one holding `payee_fee_amount`, a `signed-op` whose `entry` is `mtxPayWithPayeeFee`, and one whose `extra` holds `payeeAuth`, each beside its positive twin without the payee-fee term, and on export for `Qr::pay_request` given payee-fee terms and `Qr::from_hand_off` given a payee-fee blob |

Additional `negative.json` pairs for [§3](#payment-requests) change one field each. Cover missing and unknown
`payment`, an unsupported path, public metadata on a confidential transfer, a missing pool key, wrong family,
wrong key hash, a foreign token, a missing pinned payout key and a bundle on Zether. Against a valid payee signature,
remove a suggested zero or change the suggestion. Separately substitute a payee signature from another path or
another valid KEM record. Require digest or signature failure.

**Payment numbers.** In `receive.json` round-trip a public EVM v3 token payment to a UA with a nonzero
`pay_no`. In `negative.json` change only that number to zero. Pair a NEAR v1 token transfer and a plain
native coin transfer with the same requests adding only a nonzero `pay_no`. Require `QrPayMetaRefused`
on export and import of each invalid case, as bytes and in both URI forms. For the v3 success check
that the receiver matches the scanned number in `PaymentMeta` to settlement by the same `payId`.
Land the same signed v3 payment through `mtxPay` and, from a separate fixture, through `mtxExecuteTransfer`.
The generic landing must leave the payment unmatched, with no match by amount, payer or time. The payer's client
must report it settled without its number. The receiver must match it by `payNo`
once given the preimage and refuse a preimage with a changed `salt` or `payNo` (re-review 4, PR-12).
A generic settlement whose valid preimage (hashing to its `entryRef`) commits to a `payNo` the receiver never issued
must stay unmatched, beside the same fixture with an issued number as the control (re-review 5, PR-16).
In one transaction, land a third party's `mtxPay` with the same `PayMeta` before the payer's generic landing, and
separately a foreign contract emitting `PaymentMeta` of that `payId`. In both the payer's client must report its
payment settled without its number and offer the preimage; the `mtxPay` landing alone stays the matched control
(re-review 5, PR-14). In both the receiver must list the payer's settlement as unmatched (and the third party's
`mtxPay` settlement as matched by `payNo`), then match the unmatched row by `payNo` once given the payer's preimage
(re-review 6, PR-20). Answer the payer's landing receipt from one node with a forged `PaymentMeta` joined to its
generic settlement: the number reads as delivered, and after a restart the preimage is still in the payment's record
and handed over on request (re-review 6, Opus PR-17). After a generic landing, rescan the same `receive`, then
restart the client and rescan it again: each rescan builds a new payment with a fresh `salt` and shows no Caution
or notice, and the payment history still offers the first payment's preimage. The same holds with the first payment
pending before its `validUntil`, bound to a relayer that stays silent; that payment's fallback re-signs the same
`PayMeta`, lane and nonce unbound, and at most one of those two lands. Land two payments of one `pay_no` with
different amounts and different tokens: both land and the receiver lists both under that `payNo`, with no
duplicate or overpaid label (owner 2026-12-16; re-review 6, PR-18). Resend one confirmed payment of a `receive`
with `pay_no` to two gateways and again after a restart: the same signed bytes each time and one settlement.
Add otherwise equal EVM v3 token fixtures with `PAYABLE` ([CTR-TOK-0022](../../contracts/token-wrappers.md#CTR-TOK-0022))
enabled and disabled. With `pay_no` the disabled fixture must give `QrPayMetaRefused` on export and import, as bytes
and in both URI forms, while its ordinary transfer without `pay_no` passes as the control (re-review 4, PR-13).

**Request encoding.** Pin the §3.2 domain separator alongside the digest of each signed `pay_request.json`
row. Include a public row with `meta.salt` different from `chain_uid`. Keep the message fixed and substitute
a signature made with the domain salt omitted, then one using `meta.salt` as the domain salt. Each must
fail verification. Pin one payee-signed PQZ `pay-request` with both payout keys at the default part size
in `pay_request.json`. Pin the §4.4 info bytes and binding hash, the digest from the full request and from
pins (equal), the signature and bulk objects and every systematic part. Require byte equality in clientkeys,
Rust and the PqChat hex codec, including decoding the ordered part strings back to bytes without sending.
In separate negative rows change the slot name, replace the `sigs` map with an array, omit a pin, nest a
dotted bulk key or change a pinned length. For a public schema-0 control, omit the required empty CBOR
`body` and require refusal. Its readable URI must restore the empty byte string.

**Token policy** (owner 2026-12-16; §3.2). `exact`: the named token and amount sign, the control; another token is
`QrTokenNotAllowed` and another amount `QrAmountNotAllowed`, zero signatures. `listed` (two rows): each row's token
and amount sign; an unlisted token is `QrTokenNotAllowed`, a listed token at another amount `QrAmountNotAllowed`, and
a signed request with one row's amount changed fails signature verification. `free`: another token and amount on
the same `entryRef` sign, the control; `checkPayment` with another payee or another `entryRef` is refused. Encoding:
a present `exact` is `QrNotCanonical`; `exact` without `amount`, `listed` with zero, 17 or repeated rows and an
unknown value are `QrMalformed`; `tokens` without `listed` is `QrFieldUnknown`; each policy's digest is pinned in
`pay_request.json` when built. Re-review 7 (PR-23, PR-24, Opus PR-23, PR-24): `exact` without `amount` is
`QrMalformed` beside the same request under `free` without `amount`, accepted, the control; an envelope `token`, and
separately an envelope `amount`, beside `listed` is `QrFieldUnknown`, the two-row request without either the control;
`checkPayment` given typed data carrying the other listed row than the one the payer picked is refused with zero
signatures, the picked row the control; under `free` a suggestion in a six-decimal token and the payer's choice in an
eighteen-decimal token each display in its own decimals, and an omitted suggestion asks for an amount, never zero.
**Repeat payments** (owner 2026-12-16; re-review 7, PR-21, PR-22, PR-25, Opus PR-21, PR-22, PR-25; re-review 8,
O:PR-28, C:PR-29, C:PR-30, PR-36, Opus PR-31; §9). Pay a public `pay-request` and land it: signed on `payLane(entryRef)`
at nonce 0; scan it again: "paid 1 time, last on <date>", no Caution; confirm a further payment: signed on another lane
at nonce 0, chosen at prepare and shown in the review, and it lands: "paid 2 times". With a payment still pending,
confirm a top-up: its own lane, both land, and the review named the pending one. Under `listed`, pay row A, then with it
pending pay row B: both land, and the count reads 2. Resend one confirmation to two gateways and again after a restart:
the same signed bytes and one settlement. Cancel a pending payment's lane nonce with no payment landed, then again after
one landed: the count reads 0 (no line shown), then 1; the cancelled confirmation reads not paid once it ends `Consumed`,
without attributing a payment to another device (re-review 11, RR11-3). A payment whose every attempt ends `Expired`, its nonce
unspent past `validUntil`, reads not paid (F11-1). A payment in token B after one in token A of a `listed` request
reads "paid 1 time" before it. A payment from a second device of the same account counts on the first; with the
settlement read incomplete the line reads "paid at least". `checkPayment` given typed data on a lane or nonce other than
the client's own prepared ones (a server's) is refused with zero signatures, the client's own the control; it accepts a
first payment on `payLane(entryRef)` and a further one on another lane alike. The SDK's freshness check on a used lane
gives `PreparedStale` with zero signatures, a fresh lane the control. Two devices confirm a first payment at once: one
lands; while the node reads the other `consumed` and the feed is not yet final past it, it is pending on both devices
and no replacement payment is offered, while the user's own further payment stays allowed (F11-2); once it ends `Consumed` under CLI-SDK-0018 it is shown as not paid and the count
reads 1; one signed payment sent from both devices (the same bytes, one digest) is shown paid on both, the control. A
bound payment whose relayer stays silent, then its unbound fallback: with the original landing, and separately the
fallback landing, the payment is shown paid once and the count reads 1; another device's payment landing first on the
same lane leaves both attempts `Consumed` and the payment not paid, the control (re-review 10, RR10-2, RR10-3). The
own attempt's executed event returned by a non-decisive endpoint (a `discovered` one; the node's feed is not yet final past it, re-review 12, F12-4) shows the
payment pending; the decisive read at the final block shows it paid, the control (re-review 11, RR11-2). Under
`free`, one payment counted and another device's payment in a token outside the client's history and the profile's
listed tokens: a complete read shows "paid at least 1 time"; the same request under `exact`, one payment, read
complete, shows "paid 1 time", the control (re-review 10, RR10-8). On a family whose `pay_meta_any_lane` is
false no further payment is offered and the review says why, the EVM the control. A `bls12381-multi` group's members
given the coordinator's lane for a further payment get one digest and the aggregate lands; a member given another lane
gives a partial that does not aggregate. Second-payment fixtures on NEAR, Algorand, Sui, Aptos, Soroban, Solana, TON and
Cosmos (the first payment on `payLane(pay_ref)`, a further one on another lane, both settled), each with the collision verdict
on the family's canonical operation digest (on Soroban the emitted op digest, followed by its event, not by spent
entries alone; RR11-1), are PLANNED with each family's round.

**Chat delivery.** Follow [PqChat §1.1](../../clients/pqchat-core.md#payment-request). Round-trip fitting
requests through each store that accepts the envelope and compare the recovered parts byte for byte.
Use a fitting unsigned PQZ note-only request as the control. Adding the payout bundle must give `ContentTooLarge`
before store selection, with zero sends, including with Matrix alone. Test the common content limit at
the boundary and one byte above, and a store's smaller envelope limit separately where applicable.
For malformed requests that fit, require the same import refusals after chat delivery as on direct QR import.

## 11. Tests and gates

**PLANNED.** Per task, at its own suites (AGENTS.md "Verify"): the format core's unit tests over the vectors; one fuzz target
over every decode path (bytes, URI, text file, assembly); mutants on the bounds, the canonical check, the part binding and the
pin table, each negative row able to fail beside a positive control; a property test that every order of a payload's parts
assembles to the same payload; `cargo build --target wasm32-unknown-unknown` of the core alone and of the image layer, and
`cargo tree -e features` showing no `image` feature in the SDK's tree; the image layer's round trip (PNG, SVG, APNG, the set)
and the binary vectors through the chosen decoder, with one byte-mode segment required; a test that `sign_typed` refuses the
by-hash builder input; a test that importing a confidential `signed-op` addressed to the importer makes no call to a
decapsulation, PQZ or Zether decryption handle (a counting spy, with the ordinary balance read as its positive control).

For each request kind and each token family, use a six-decimal token with `shieldScale = 10,000`.
Suggest 100,000 public units and choose 70,000. Show the two labels with 0.10 and 0.07 tokens.
Build for 70,000 on the public path and 7 shielded units on the amount-hidden and anonymous paths
using operations that admit 7. Check the quote, proof where applicable and signed payment. Change the choice
to 70,001. The public payment needs a new quote and confirmation. Both private choices must fail with
`QrAmountNotScaled` before a new quote, proof or signature. A signed suggestion of 70,001 still verifies
and allows a choice of 70,000. Repeat at scale 1 with a suggestion of 10 and choice of 7, and with no
suggestion (prompt the payer). Keep the original request verifiable and its suggestion out of confidential
`signed-op` payloads. Check that registry publication remains byte-identical. For a taxed invoice (§3.2):
beside `tax_rate_ppm` the choice of 70,000 against the suggestion of 100,000 builds, with the tax of the class's
rate for 7 units; beside `tax_amount` the same choice is `QrAmountNotAllowed` before a quote, proof or
signature, and the request's own amount builds. A signed rate invoice that suggests 70,001 verifies and builds
at a choice of 70,000; a `tax_amount` invoice whose `amount` is 70,001, and one whose `tax_amount` is no multiple
of the scale, are each `QrAmountNotScaled` with no quote, proof or signature. On a fixed clock a taxed invoice
at `valid_until = now` builds and at `now − 1` is `QrExpired`; without the field it builds; with a present zero
it is `QrMalformed`, and its digest equals that of the same invoice without the field, which is why.

For both request kinds, test a `CREATOR` pass in each pool with distinct payout and change recipients.
Choose 70,000 public units at scale 10,000 for the change payee. From a note of 100 with `fee = 2`
and no other fees, check that the review and proof give the payout recipient 91 and the payee 7.
Setting `w = 7` instead would pass 91 and must fail with `Argument`, no proof and zero sends.
Raise the fee to 5 with `w = 91`. Refuse the residual of 4 under the original choice. Test two fresh
quotes separately. Keep `w = 91` and explicitly choose 40,000 public units, or revise `w` to 88 and
keep the original choice. Each needs a new confirmation showing both outputs and the fee. Declining
sends nothing. Confirming permits the new attempt. For a linked PQZ step A, verify that `fee = 2`,
`feeB = 1`, `feeL = 3` and `w = 87` leave 7. Increase each deferred fee alone by 1 before the first
spend and require refusal at the unchanged choice and payout.

Export a native EVM `receive` to an address with only `amount` among §8.1's warning fields. Require the
clear-text warning for both `scaas:` forms and EIP-681, including for zero. Omit `amount` as the control.
Test the TUI's snapshot of a drawn QR at a size that holds it; the review rows the rulings added, each against its exact text: the
confidential fixed line with its public-field names, the relayer row in both states derived from the mode bits (and not from the
field), the unsigned Caution of every readable import, "payee is a contact" apart from "signed by"; a CLI end-to-end on a local chain: `op hand-off` → `qr hand-off` →
`qr export --format png-set` → `qr import` → `op import-signed` → submit, for a secp256k1 and an `mldsa65` signer. Before the
build fixes the timing (Q1 ruled the bound): a simulation of the coder at k = 6, 11, 68 and 72 with 10 % and 20 % frame loss, and
a measured scan time on two phones for each class and for signature parts above version 30, reported, not a gate. Before the
EIP-681 export ships: two common wallets read each of its forms (native, ERC-20, with and without `amount`, on a chain they do
not know), reported, not a gate.

**Residuals** (stated, not fixed by this frame):

| Residual | Cost | Who avoids it |
|---|---|---|
| An unbound confidential `signed-op` landed first by the partner or anyone holding it (§6) | the scanner's relay reverts at the nonce: the gas of a failed transaction of that size (a PQZL transfer about 77 KB of calldata, PQZH about 264 KB), under its cap each time | the scanner, by asking the signer to bind the operation to its payer address, or by declining an unbound one |
| The same race with a `pqzVerdict` of the racer's choice (it is outside every signature, §3.3) | UNSURE: a revert with nothing consumed costs as the row above; settled by the PQZ entry's verdict branch when the import is built | as above |
| A readable text made before a release moved its chain key's pair (§4.1) | the text names the chain after the move; its base64url twin is refused | the chain's operator, by a new key for a new chain (NET-ALL-0025) |

## 12. Owner questions

Q1 to Q8 are ruled (2026-11-28); each rule lives in the section named, the text below is the record.

- **Q1. The class (b) bound.** Ruled (owner 2026-11-28): as recommended. Recommendation: k ≤ 72 (≈ 82 KB, about 15 to 20 s at 5 frames a second), so a PQZL transfer at
  `n2048-kmax1024` goes by animated QR, fixed after the simulation and measurement of §11; the alternative is k ≤ 24 (≈ 27 KB,
  about 5 to 6 s), Zether only, PQZ always by the bulk file.
- **Q2. Payment requests without a payer.** Ruled (owner 2026-11-28): a `pay-request` only carries what the payer needs to pay; `payer` is optional and anyone may pay it. Whether a public request counts as paid (one or several payments by `entryRef`, partial payments, refunds, CTR-MTX-0003 / CTR-MTX-0031) is the payee's reconciliation from the chain's events, never the QR's or the payer's client's: the scanner pays and shows only its own history of payments to the same payee and `pay_no` as a Caution.
- **Q3. The payee's signature on a payment request.** Ruled (owner 2026-11-28): as recommended, the signature stays optional; checking the payment details before paying is the payer's own responsibility (the review shows what the payer needs, the signer and whether it is a known contact). Recommendation: keep it optional, under its own off-chain purpose (§3.2);
  the review shows "signed by <UA>, a known contact" or "not a known contact", and an unsigned request carries a Caution that
  anyone can show it.
- **Q4. Bulk by hash from a node.** Ruled (owner 2026-11-28): as recommended. Recommendation: not in this frame; the bulk file and a PqChat or Matrix attachment cover it,
  the Arweave store later (§6.4); a node endpoint would be its own node rule if asked for.
- **Q5. EIP-681 for EVM receive requests**, readable by other wallets. Ruled (owner 2026-11-28, revised the same day): `scaas:`
  stays the canonical form; an **optional EIP-681 export** is added for a `receive` only (§8.1).
- **Q6. The default error correction level.** Ruled (owner 2026-11-28): as recommended. Recommendation: L by default (screens and files, fewer parts: the `mldsa65`
  vector is 2 signature parts), M as an export option for print.
- **Q7. Confidential imports.** Ruled (owner 2026-11-28): a confidential operation (PQZ or Zether, kept apart) is importable
  for scan and submit only, under `Limits::max_native_cost`; `relayer` is not bound to the scanner: the signer chooses, unbound by default (any relayer, the scanner or a gateway, may submit it, fee 0 allowed) or bound to a named relayer (owner 2026-11-28); the review shows a fixed line
  "amount hidden: you pay <quote>, and this client cannot tell whether you receive anything". **Scope clarified by the
  owner 2026-12-16.** Only the signed confidential operation's payload is forbidden to state its hidden amount (§6).
  An off-chain request may suggest a different amount ([§3](#payment-requests)). The scanner never decrypts
  the operation's ciphertexts to learn the amount (ARCH-POS-0013). A recipient learns what it received only from its own
  balance in chain state after the operation lands. The SDK's JSON cap rises to 1 MiB, the figure recorded against the largest
  PQZH transfer of the vectors, when this is built. The rule as specified: §6 (the import's checks, the cost cap, the public
  signed fields), §9 (the fixed line).
- **Q8. A payee-fee request and the unbound default.** Ruled (owner 2026-11-28): a QR `pay-request` does not offer the payee-fee
  mode. The payee-fee settlement needs the payer's payment bound to the relayer (`PayeeFeeShape`, `MODE_RESTRICT_RELAYER`
  required, [CTR-MTX-0006](../../contracts/metatx.md#CTR-MTX-0006)), against the unbound default; the QR formats carry none, and it
  stays available outside them. The rule: §3.2, §3.3.

## 13. Appendix: refusals

Named refusals of the format core and the SDK's QR calls (the CLI maps each to its code and exit code,
[CLI-CMD-0001](../../clients/scaas-cli.md#CLI-CMD-0001)): `QrMalformed` (not the subset, a wrong type, a missing field),
`QrNotCanonical` (the CBOR or the URI form), `QrFieldUnknown`, `QrFieldDuplicate`, `QrVersion`, `QrKindUnknown`, `QrDepth`,
`QrTooLarge` (a part, a line, a file, a count above its bound), `QrInfoTooLarge`, `QrInfoConflict`, `QrPartForeign`,
`QrPartConflict`, `QrPartIndex`, `QrPartCount`, `QrIncomplete`, `QrDigestMismatch`, `QrSignatureInvalid`, `QrPinRefused`,
`QrBulkMismatch` (a pin or the CRC-32 of an assembled object), `QrBulkMissing`, `QrEip681Refused` (a payload the EIP-681 export
cannot carry), `QrNotScaas` (an EIP-681 or other non-`scaas:` URI scanned), `QrNoReadableForm` (a payload the readable URI form
cannot carry),
`QrPayeeFeeRefused` (a payee-fee settlement, which no QR form carries, at export and import), `QrSchemaRefused`,
`QrPayMetaRefused`, `QrAmountNotScaled` (the payer's choice cannot be expressed in whole operation units),
`QrTokenNotAllowed` (a token the request's token policy does not allow), `QrAmountNotAllowed` (an amount other than the one
the request's token policy binds),
`QrPayerMismatch`, `QrExpired`, `QrSourceRefused`, `QrNeedsScaas`, `QrNotFound` (no QR in an image), `QrImageTooLarge`,
`QrTerminalTooSmall`, `QrNotBuilt` (a payload kind, a path or a frame this format defines and the build in hand does not
read or make, a repair frame among them: refused whole, nothing of it used; added 2026-12-29); and the existing `ChainProfileMismatch` (a different chain pair, unknown chain key or
unlisted hand-off contract, the message telling which) and `Import*` refusals of the hand-off import.

**An invoice of another chain has two names, one a layer** (2026-12-29, as built; a naming question for the controller
if one name is wanted). The carrier's reader, which holds the payload's chain pair, refuses it `ChainProfileMismatch`
as above. The SDK's invoice check, which is given an invoice's fields and no payload, answers `QrTokenNotAllowed`:
the token is none of this chain's. Both refuse before any node is asked and before anything is signed, and a client
that reads a QR meets the reader's name first.
