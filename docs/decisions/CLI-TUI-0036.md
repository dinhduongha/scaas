<a id="CLI-TUI-0036"></a>
### CLI-TUI-0036 — The taxed confidential payment in the end-user clients: four routes on their own screens, no choice made for the user, lists read on request, no act after a match
- old: — · status: current · owner: no · date: 2026-12-28 · normative: decisions/CLI-TUI-0036.md#CLI-TUI-0036 · superseded-by: —

**Rule.** For an end-user client (`scaas-tui`, scaas-app). (1) **Four routes, four places:** a taxed payment from a
Zether balance, from a PQZ balance, from a note of the Zether pool and from a note of the PQZ pool are each offered
with their own token family and source; no form, list or figure holds two of them. (2) **Nothing is chosen for the
user:** the client pre-selects no tax class, no untaxed payment and no price, also where the SDK's offer holds one
class only, and confirm is not live before the choice; an invoice that is not signed is paid only after the user
confirmed that on the screen that says so. (3) **An invoice is data:** taking one in (from a QR text, a file or a
chat's payment request) makes no request; the first request is made when the user opens its payment. (4) **Lists on
request:** the payments a UA received and the payments it sent are read when the user asks on that screen, as a
pool is scanned ([CLI-TUI-0035](CLI-TUI-0035.md) (3)), and a received payment is not notified (the same, (4)); when the next page may be asked is
[CLI-TUI-0037](CLI-TUI-0037.md).
(5) **Paid is the SDK's word:** a payment is drawn as paying an invoice only where the SDK's match says so, with
each difference it names otherwise; the client derives none from an amount, a class or a reference. (6) **No act
after a match:** a match, an opened amount or a reference read from an envelope starts no request, message,
receipt or write; whatever follows is the user's own act. (7) **One id a payment:** the id a client gives the SDK
for a payment is the same for every try of it and new for a new payment, and is kept on the device with the
payment's row. (8) **What was handled** (the place a seller's list was read up to, and the seller's own mark that
an invoice was served) is kept in the client's own configuration, apart for each user profile, holds no secret and
no amount, and is rebuilt by reading the list from its start.
**Status.** SPECIFIED, nothing built.
**Why.** The taxed payments' specs leave their L7 as PLANNED "with their own rounds"; these are the readings of
the rules that exist ([PTX-0015](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0015): nothing is chosen
for the person; [ARCH-POS-0013](ARCH-POS-0013.md); [CLI-TUI-0003](../clients/scaas-tui.md#CLI-TUI-0003)) that a
screen needs and no rule states for a client.
**Cost if wrong.** A buyer taxed in a class it did not pick; a seller's client that answers a payment by itself and
so tells its sender what an envelope or an amount opened to; one figure that adds Zether and PQZ.
**Source.** Controller calls 2026-12-28 (owner: no, the owner may override);
[spec](../superpowers/specs/2026-12-28-taxed-payment-clients.md) §3 to §5.
