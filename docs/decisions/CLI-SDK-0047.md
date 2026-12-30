<a id="CLI-SDK-0047"></a>
### CLI-SDK-0047 — Making a seller's invoice tells a node nothing of the sale
- old: — · status: current · owner: no · date: 2026-12-28 · normative: decisions/CLI-SDK-0047.md#CLI-SDK-0047 · superseded-by: —

**Rule.** The SDK call that makes a seller's invoice, for a Zether token and for a PQZ token alike, each its
own call, asks a node nothing that names the buyer, the price, the tax or the reference, and sends the invoice
nowhere; at most it reads the token's own public rows. The reference's `salt` is drawn fresh from the system's
randomness for every invoice and is answered to the caller alone. The invoice names no class
([PTX-0015](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0015)).
**Status.** BUILT, UNAUDITED (PQZ: `clients/scaas-sdk/src/confidential/tax_seller.rs` `pqz_tax_invoice`,
`clients/scaas-sdk/tests/confidential_tax.rs` `tax_seller_issues_its_invoice`; Zether:
`clients/scaas-sdk/src/confidential/zether_tax_seller.rs`), by [the SDK's client calls](../superpowers/plans/2026-12-28-sdk-client-calls.md).
**Why.** An invoice is an off-chain message between two parties; the chain and its nodes learn of a sale only
from the payment.
**Cost if wrong.** A node links a seller's address to a price or a buyer before any payment; a repeated `salt` links two
invoices' references.
**Source.** Controller call 2026-12-28 (owner: no, the owner may override), after review row S-4 of the L7 texts;
needed by [the taxed payment's clients](../superpowers/specs/2026-12-28-taxed-payment-clients.md) §6.
