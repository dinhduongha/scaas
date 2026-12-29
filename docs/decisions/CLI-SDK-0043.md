<a id="CLI-SDK-0043"></a>
### CLI-SDK-0043 — One reader for both carriers of an invoice: bounded, asking nothing, never answering a signature as valid
- old: — · status: current · owner: no · date: 2026-12-28 · normative: decisions/CLI-SDK-0043.md#CLI-SDK-0043 · superseded-by: —

**Rule.** One SDK call reads an invoice from either carrier, the QR `pay-request`'s text and a chat's payment
request, whose parts carry the canonical bytes of one `pay-request`
([pqchat-core.md](../clients/pqchat-core.md#payment-request)), and answers the same named fields with the same
refusals, the QR format's, by name. (1) It is bounded before it allocates, by
[CLI-QR-0003](CLI-QR-0003.md)'s limits on length, parts and depth. (2) It asks no node and no store, reads no key,
signs nothing and keeps nothing: the caller hands every part. (3) It answers a signature as bytes present or
absent; whether one holds is the answer of the SDK's check of an invoice and never the reader's. (4) Its answer
says which carrier was read and nothing of the sender beyond the invoice's own fields: a chat's sender is never
answered as the invoice's signer.
**Status.** BUILT, UNAUDITED (`clients/scaas-sdk/src/confidential/invoice_carrier.rs` `tax_invoice_read`;
`clients/scaas-sdk/tests/tax_invoice_carrier.rs`), by [the SDK's client calls](../superpowers/plans/2026-12-28-sdk-client-calls.md). A chat's own content type is the chat core's
and not built: the parts are fixtures.
**Why.** Two readers would differ in a bound or a refusal sooner or later, and a client would then hold the
difference. A reader that asks a node tells it that an invoice arrived before its user chose to open it.
**Cost if wrong.** A crafted carrier exhausts memory or the stack and ends the process; a client takes a chat's sender for
the payee who signed.
**Source.** Controller call 2026-12-28 (owner: no, the owner may override), after review row S-4 of the L7 texts;
needed by [the taxed payment's clients](../superpowers/specs/2026-12-28-taxed-payment-clients.md) §6.
