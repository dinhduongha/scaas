<a id="CLI-QR-0004"></a>
### CLI-QR-0004 — A payload too large for one QR is split by meaning: a complete info QR first, signature QRs bound to it, the digest rebuilt and the signature verified before any submit
- old: — · status: current · owner: yes · date: 2026-11-28 · normative: decisions/CLI-QR-0004.md#CLI-QR-0004 · superseded-by: —

**Rule.** When a payload is too big for one QR it is split by meaning first. (1) The information (the intent's named fields,
chain uid, contract, entry, `valid_until`, the payer and relayer bindings, and the typed-data digest it signs) is in its own QR,
complete and reviewable on its own: a scanner shows the full review from it before any signature arrives. (2) The signature,
and the signer's key if needed, is in its own QRs; each carries the digest or a hash of the info part and its part index and
count, so the parts bind to exactly one info QR in any scan order, and a mismatched part is refused by name. (3) The scanner
recomputes the digest from the info QR's fields, never trusting a digest field alone, and verifies the signature against it
before offering to submit. (4) Only a signature larger than one QR is chunked. (5) The same split holds in every export form:
the PNG and SVG set, the animated form, and the text file holding all parts.
**Status.** BUILT, UNAUDITED, for a `pay-request`'s info part, its signature parts and, of item (5), the text file that holds them
(`clients/scaas-qr/src/parts.rs`, with their vectors). Item (5)'s PNG and SVG set and its animated form: SPECIFIED, nothing
built (CLI-QR-0005, CLI-QR-0006). A `signed-op`'s: SPECIFIED, its vectors PLANNED, a 2-part `mldsa65` signature among them
(CLI-QR-0008).
**Why.** A post-quantum signature (ML-DSA-65 with its key, 5,261 bytes) does not fit one QR; splitting by meaning keeps the review
whole and the signature checkable, where a blind cut would leave a scanner holding half an intent.
**Cost if wrong.** A review shown from a partial payload; parts of two intents mixed; a forged digest field trusted.
**Source.** Owner ruling 2026-11-28, items (1) to (5) as above, with vectors for an info QR and a 2-part ML-DSA-65 signature.
[QR spec](../superpowers/specs/2026-11-28-qr-payloads.md) §5.

Change (controller 2026-11-28; owner: no, owner may override; status: SPECIFIED; after the Fable review of 2026-11-28, F-1, F-2,
F-7, A-4, A-11, E-5, E-6, E-14, B-2): the means. (a) The binding hash is `keccak256("scaas.qr.info.v1" ‖ the info part's
canonical bytes)`; it is consistency, not authentication, and every review row outside the signatures carries the source
"request". (b) The info part declares its signature slots, each with its part count and digest, and its bulk.
For requests use [QR §4.4](../superpowers/specs/2026-11-28-qr-payloads.md#request-parts). A `signed-op` has
`auth` and each signature the entry takes in `extra`, such as `pqzAuth` or `ownerSig`. `Qr::review_info` gives the review from the
info part with the signer rows "not verified yet", and the confirm is offered only on the assembled payload's review, once every
declared part is held and checked. (c) Refusals: `QrPartForeign` (dropped), `QrInfoConflict` (a second info part), and
`QrPartConflict`, `QrPartCount`, `QrPartIndex` refuse the whole import; `QrIncomplete` names what is missing; a review once open is
frozen to its info hash. (d) The signature check follows what the key really signs: a native key over the digest; a derived UA
after `ua-rs` derives `signer` from the key data, over the UA message of its kind, the entry's purpose, the registry domain and
the digest; a registry-held key or kind, an `msig` or an ERC-1271 account through a registry read over the RPC list, else the
chain's simulation, and the review says which ran. (e) The chunks are the systematic fragments of the fountain coder of
CLI-QR-0005 (plain numbered chunks, no repair frames), at most 16 a slot and 32 in all, cut to the part maximum (one QR by
default, down to 1,140 bytes as an option). Above the limit, refuse with `QrTooLarge`. Only a `signed-op`
has the file fallback of [CLI-QR-0003](CLI-QR-0003.md).
