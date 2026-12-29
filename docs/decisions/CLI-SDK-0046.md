<a id="CLI-SDK-0046"></a>
### CLI-SDK-0046 — An invoice is checked without a read first; the token's read is made only when the user goes on to pay, and tells a watching payee that the invoice was opened
- old: — · status: current · owner: no · date: 2026-12-28 · normative: decisions/CLI-SDK-0046.md#CLI-SDK-0046 · superseded-by: —

**Rule.** For both families, each with its own calls. (1) **The check without a read:** one call answers
what can be known of an invoice with no request: whether its signature holds (a wrong one is refused with
nothing read), its chain, its expiry against the device's clock, its payer against the buyer, its fields'
form. (2) **The offer** is another call: it reads the invoice's token (its classes and its scale) and answers
every class the invoice can be paid in, each with its mode and bounds and whether it is retired (as built, 2026-12-29:
the retired classes are a field of their own, `retired`, and `classes` holds the live ones only, so a caller that
lists `classes` offers no retired one), whether an
untaxed payment is a choice, the price and whether it may be edited; it marks none, with several classes and
with one. It makes that read only for an invoice that passed (1), and its requests name the token alone, never
the payee, the price or the reference. What it answered is read again by the payment's review, which says what
changed. (3) **What the read tells, stated plainly:** the token is the payee's choice. A payee who names a
token in one invoice only and watches a node the buyer reads from learns that this invoice was opened, when, and
from which address; since a wrong signature makes no read, it also learns that its signature was accepted. The
SDK does not hide this and no client claims it does. (4) So a caller makes the offer's call only on the user's
act of going on to pay, after the token and the result of (1) were shown
([CLI-TUI-0036](CLI-TUI-0036.md) (3)).
**Status.** BUILT, UNAUDITED (`clients/scaas-sdk/src/tax/invoice.rs` `for_buyer`, `invoice_offer`; for PQZ
`clients/scaas-sdk/tests/confidential_tax.rs` `tax_offer_reads_after_the_check`, for Zether
`clients/scaas-sdk/src/confidential/zether_tax_tests.rs` `ztax_offer_reads_after_the_check`), by [the SDK's client calls](../superpowers/plans/2026-12-28-sdk-client-calls.md).
**Why.** Nothing is chosen for the person (PTX-0015), so a buyer must see the classes, which only the token's
state gives; that read is the first thing an invoice makes a device do, and the party who wrote the invoice chose
where it lands.
**Cost if wrong.** A device that reads the token when an invoice arrives confirms receipt to its sender without the
user's act; a text that says the payee learns nothing overstates.
**Source.** Controller call 2026-12-28 (owner: no, the owner may override), after review row S-4 of the L7 texts;
needed by [the taxed payment's clients](../superpowers/specs/2026-12-28-taxed-payment-clients.md) §6.
