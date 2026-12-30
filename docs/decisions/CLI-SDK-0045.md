<a id="CLI-SDK-0045"></a>
### CLI-SDK-0045 — The builder of an invoice's carrier writes only what was issued
- old: — · status: current · owner: no · date: 2026-12-28 · normative: decisions/CLI-SDK-0045.md#CLI-SDK-0045 · superseded-by: —

**Rule.** The SDK call that builds a carrier takes an issued invoice and answers its carrier in the forms the
QR format has for it: the same bytes for the same invoice, a signed invoice too large for one part in its parts.
It adds no field and nothing of the seller's device, asks no node, and sends the carrier nowhere. The invoice's
`salt` is in the carrier only where the format puts it and is in no log.
**Status.** BUILT, UNAUDITED (`clients/scaas-sdk/src/confidential/invoice_carrier.rs` `tax_invoice_carrier`,
`tax_invoice_request`; `carrier_of_an_issued_invoice_is_read_back`), by [the SDK's client calls](../superpowers/plans/2026-12-28-sdk-client-calls.md).
**Why.** The seller hands the carrier to a buyer it may not trust; the signature covers the issued fields, so a
carrier that differed from them would be refused or, worse, read differently.
**Cost if wrong.** A carrier that tells a buyer something of the seller's device, or a `salt` that leaks and lets a third
party link the reference.
**Source.** Controller call 2026-12-28 (owner: no, the owner may override), after review row S-4 of the L7 texts;
needed by [the taxed payment's clients](../superpowers/specs/2026-12-28-taxed-payment-clients.md) §6.
