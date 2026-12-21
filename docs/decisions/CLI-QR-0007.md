<a id="CLI-QR-0007"></a>
### CLI-QR-0007 — A scanned QR is untrusted: never signed on scan, reviewed and quoted in full, chain mismatch refused, expiry shown and capped, replay as the contracts rule, nothing decrypted, no secret in any payload, `link` only in its own flow
- old: — · status: current · owner: no · date: 2026-11-28 · normative: decisions/CLI-QR-0007.md#CLI-QR-0007 · superseded-by: —

**Rule.** A scan ends in the SDK's `SignReview` and quote (CLI-SDK-0035), including `PayMeta`'s `pay_no`, `save`
(with its cost), `schema` and `body` where applicable. Any signature, the payer's or the scanner's native transaction, is made only on the user's confirm of the
assembled payload's review (CLI-SDK-0036), and a fresh quote above the reviewed one asks again (CLI-PQV-0018). Another chain pair
than the active chain profile's: `ChainProfileMismatch`; a `signed-op` on an unlisted contract: refused as the import refuses; an unlisted
token in a `receive` or `pay-request`: a Caution; a `pay-request` naming another payer (when it names one): `QrPayerMismatch`. `valid_until` is shown when present.
A public `pay-request` less than 120 s ahead is `QrExpired`, a `signed-op` the import's `ImportExpired`; the payer's own `validUntil` is
the smaller of the request's and the client's cap (10 minutes by default). A signature runs at most once; a consumed `signed-op`
is `ImportConsumed`; a public `pay-request` may be paid several times, the first payment on `payLane(entryRef)` at nonce 0 and a further one on
another lane the client chooses, one signed payment per confirmation (CTR-MTX-0010; owner 2026-12-16). Nothing in a scanned payload or its
bulk is decrypted, trial-decrypted or opened (ARCH-POS-0013); a confidential `signed-op` review shows the fixed line "amount hidden: you pay
<quote>, and this client cannot tell whether you receive anything" (owner Q7) and the operation's public signed fields by name. For
requests, including the suggestion and the source of each path's public keys, see
[CLI-QR-0002](CLI-QR-0002.md) (owner 2026-12-16). No payload carries a seed, private key, opening, blinding, sender
randomness or encrypted body's plaintext. A `scaas:` URI only starts an import. A `link` is accepted only in a "link a new device"
flow the user started, from live camera frames, ending in a confirm that the scanned device receives the whole wallet, with its
start time inside the link window on the scanner's clock; elsewhere `QrSourceRefused` (CLI-UAL-0012: the authentication is the
user's act of scanning their own device's screen). scaas-app's default build scans a native-address `receive` only.
**Status.** SPECIFIED, nothing built. UNAUDITED.
**Why.** Whoever made a QR chose its bytes; a scanner that signs, decrypts or trusts what it reads becomes the attacker's tool.
**Cost if wrong.** A signature the user did not review; a decryption oracle over a scanned ciphertext; a wallet copied to a device
shown on someone else's screen.
**Source.** Controller design in the [QR spec](../superpowers/specs/2026-11-28-qr-payloads.md) §3.4, §9, after the Fable review of
2026-11-28 (E-1, F-5, E-9 to E-12, B-6), owner may override; the owner's ruling of 2026-11-28 lists the safety points (untrusted
data, bounded decode, the full review before signing, never sign on scan, chain and contract mismatch, expiry, the contracts'
replay rules, no decryption oracle, what a confidential QR may carry).

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; re-review 6, PR-19). "At nonce 0 by default" becomes "at that
lane's current nonce, once per confirmation": a public `pay-request` may be paid several times, and a later scan shows
"paid N times, last on <date>" with no Caution ([CLI-QR-0002](CLI-QR-0002.md), [CLI-SGN-0005](CLI-SGN-0005.md)).

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; re-review 7, PR-21, PR-22). This replaces the re-review 6
Change above. Each deliberate payment of a public `pay-request` takes its own per-payment lane at nonce 0
([CTR-MTX-0010](../contracts/metatx.md#per-payment-lane), controller call), and a resend of one confirmation reuses its bytes. "Paid N times" counts the
payer's settlements of that `entryRef` over the allowed tokens, never a lane nonce. A payment still pending is shown as
pending, and a new confirmation lands beside it ([CLI-QR-0002](CLI-QR-0002.md), [QR §9](../superpowers/specs/2026-11-28-qr-payloads.md#9-safety-on-scan)).

Change (owner 2026-12-16, owner: yes, status: SPECIFIED; re-review 8, O:PR-28). Nothing forces a lane: this
replaces the per-payment lane of the Change above. The first payment of a public `pay-request` goes on
`payLane(entryRef)` at nonce 0, a further one on another lane the client chooses at prepare where the token's pay-meta
entry accepts it ([CTR-MTX-0010](../contracts/metatx.md#per-payment-lane), [CLI-QR-0002](CLI-QR-0002.md)).
