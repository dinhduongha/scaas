<a id="CLI-SDK-0044"></a>
### CLI-SDK-0044 — Text in an invoice is data: bounded bytes, not interpreted, not followed
- old: — · status: current · owner: no · date: 2026-12-28 · normative: decisions/CLI-SDK-0044.md#CLI-SDK-0044 · superseded-by: —

**Rule.** The SDK's reader of an invoice ([CLI-SDK-0043](CLI-SDK-0043.md)) answers every text field as bytes
it bounded and did not interpret. It runs no link, resolves no name, and fetches nothing a field names; no later
SDK call does so because of an invoice's text either. Filtering for a screen is the client's
([CLI-TUI-0005](../clients/scaas-tui.md#CLI-TUI-0005)); the SDK neither filters nor trusts.
**Status.** BUILT, UNAUDITED (the format core's text rule, `clients/scaas-qr/src/cbor.rs`;
`clients/scaas-sdk/tests/tax_invoice_carrier.rs`), by [the SDK's client calls](../superpowers/plans/2026-12-28-sdk-client-calls.md).
**Why.** Every field of an invoice is written by the other party, signed or not.
**Cost if wrong.** A payee's text makes the buyer's device call out, or changes what a review shows.
**Source.** Controller call 2026-12-28 (owner: no, the owner may override), after review row S-4 of the L7 texts;
needed by [the taxed payment's clients](../superpowers/specs/2026-12-28-taxed-payment-clients.md) §6.
