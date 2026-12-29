# The taxed confidential payment: L7, clients

**Status:** SPECIFIED; nothing of it is built in any client; scaas-app's screens and the browser are PLANNED. Date
2026-12-28. Not reviewed. One client text for the four routes of the taxed confidential payment, because what a
screen owes is the same on each; the routes themselves stay apart, on the screens and in every section here (Zether
≠ PQZ; a balance ≠ a pool). It closes the "L5 to L7 (PLANNED)" lines of the four specs for L7: part 1 and part 2
of [the PQZ one](2026-12-22-pqz-taxed-payment.md) (§6.6) and [its pool's](2026-12-22-pqz-pool-taxed-payment.md)
(§9.6), part 1 and part 2 of [the Zether one](2026-12-22-zether-taxed-payment.md) (§6.6) and
[its pool's](2026-12-22-zether-pool-taxed-payment.md) (§5's line). It changes no rule of theirs. Everything
cryptographic below this layer is **UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)).

**Rule ids.** Two entries, both controller calls (owner: no): [CLI-TUI-0036](../../decisions/CLI-TUI-0036.md),
and [CLI-TUI-0037](../../decisions/CLI-TUI-0037.md) for the moment a request may follow a read; the rest is the
reading of rules that exist. Its plan: [2026-12-28-taxed-payment-clients](../plans/2026-12-28-taxed-payment-clients.md).

**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on,** as it stands on 2026-12-28 at `dev` `17739fc16` (read, nothing run):

| Below | What this takes | State |
|---|---|---|
| The taxed payment from a Zether balance, L4 | `zether_tax_invoice`, `zether_tax_invoice_check`, `zether_tax_review`, `prepare_zether_tax_payment`, `zether_tax_sent`, `zether_tax_credits`, `zether_tax_match` | in `dev` |
| The taxed payment from a PQZ balance, L4 | `pqz_invoice_offer`, `pqz_tax_fit`, `prepare_pqz_tax_payment`, `pqz_tax_reread`, `pqz_tax_confirm`, `pqz_tax_sent`, `pqz_tax_received`, `pqz_tax_seller_match` | in `dev`, for a holder of a registry key ([part 1](2026-12-22-pqz-taxed-payment.md) §6.5 says what is not) |
| The taxed payment from a Zether note, L4 | `zether_anon_tax_review`, `zether_anon_tax_pay`; the notes' scan returns the taxed payments made and received | in `dev` |
| The taxed payment from a PQZ note, L4 | the operation of [PPX-0060](2026-12-22-pqz-pool-taxed-payment.md#PPX-0060) | in `dev` since pull request 226 (`79bb4c000`): Task 25 of lane `pqz-pool-l6-s` |
| The received list from state ([PFS-0005](2026-12-27-payment-from-state.md#PFS-0005)) | `zether_received`, `pqz_received`; `zether_tax_credits` and `pqz_tax_received` as that walk filtered | **not in `dev`**: Task A4 of branch `payment-from-state-readers`. The received list's screen waits for it (§5) |
| The carriers | the QR `pay-request` ([CLI-QR-0002](../../decisions/CLI-QR-0002.md)); the chat's [payment request](../../clients/pqchat-core.md#payment-request) | of the QR, only the payee's signature over the request's fields is built (`ua-rs`); its wire form and the crate `scaas-qr` are not. The chat's content type is SPECIFIED, not built. The SDK calls a client lacks: §6, made by [the SDK's client calls](../plans/2026-12-28-sdk-client-calls.md) before any screen that needs them |
| `scaas-tui` | the review, the confirm, the activity list, the error table | branch `scaas-tui`, not in `dev`: [its plan](../plans/2026-12-28-scaas-tui-onto-dev.md) |
| The second auditor ([SAU-0071](2026-12-27-second-auditor.md#SAU-0071)) | its lines on these same screens | nothing built; not specified here |

## 1. What a client shows (SPECIFIED)

Four things, on each route that has them:

1. **The seller's invoice:** made, shown and handed over.
2. **The buyer's payment:** the invoice taken in, its class and terms, the review, the confirmation.
3. **The seller's match:** each received payment against the invoice it answers.
4. **The lists from state:** what the UA received and what it sent.

**A client draws; it decides nothing.** Every amount, class, bound, warning, refusal and verdict is the SDK's,
drawn under the SDK's name ([CLI-TUI-0017](../../clients/scaas-tui.md#CLI-TUI-0017)). A value the screen needs and
the SDK does not give is a finding for the SDK, never a computation of the client; §6 lists those found.

## 2. The four routes (SPECIFIED)

| Route | Seller's invoice | Buyer's payment | Seller's match | Lists |
|---|---|---|---|---|
| **Z**: from a Zether balance | `zether_tax_invoice` | `zether_tax_invoice_check`, `zether_tax_review`, `prepare_zether_tax_payment` | `zether_tax_match` | sent: `zether_tax_sent`; received: `zether_tax_credits`, and `zether_received` when built |
| **P**: from a PQZ balance | none in the SDK (§6) | `pqz_invoice_offer`, `pqz_tax_fit`, `prepare_pqz_tax_payment`; after a changed value `pqz_tax_reread`, `pqz_tax_confirm` | `pqz_tax_seller_match` | sent: `pqz_tax_sent`; received: `pqz_tax_received`, and `pqz_received` when built |
| **ZP**: from a note of the Zether pool | the seller's side is route Z's: a pool payment credits the seller's Zether account | `zether_anon_tax_review`, `zether_anon_tax_pay` | route Z's | paid from notes and received: in the pool's scan (`ZetherAnonNotes`' `paid` and `taxed`), read on that screen's request |
| **PP**: from a note of the PQZ pool | route P's | the SDK's operation, when built | route P's | as the SDK gives them, when built |

Each route is offered where its token family and its source are: Z and P with the confidential account of their
family, ZP and PP on their pool's withdraw screen, built by this text's plan and not by the pool's (which is why the pools'
specs list these calls under "on none of the five"), behind that screen's own gates: for ZP the reference string
loaded (`zether_anon_ready`), as for every operation of the Zether pool that proves
([Zether pool §23.14a](2026-11-30-zether-anonymity-clients.md), [PQZ pool §28.14a](2026-11-30-pqz-anonymity-clients.md)).
No form, list or figure holds two routes (CLI-TUI-0036 (1)). The public taxed payment of the regulated kinds
(`prepare_pay_with_tax`) is no confidential payment and is not this text's: it is an entry of the token's own forms.

## 3. The invoice and the payment (SPECIFIED)

How the rules that exist read; CLI-TUI-0036's points are marked.

| Existing rule | For a taxed payment's screens |
|---|---|
| The seller's invoice states a price, the tax as a rate or an amount, and a reference under a fresh salt; it states no class and claims no check ([PTX-0015](2026-12-22-pqz-taxed-payment.md#PTX-0015)) | the invoice form holds those fields and no class field; the made invoice is shown field by field, with whether it is signed; its `salt` is the seller's to keep with the invoice (the match needs it) and is drawn nowhere but on the invoice's own view |
| An invoice is carried as the QR `pay-request` or as the chat's payment request, the same named fields ([CLI-QR-0002](../../decisions/CLI-QR-0002.md)) | a client hands over and takes in an invoice only through an SDK or app-core call that builds or reads the carrier; it holds no byte format of its own (CLI-TUI-0017). Taking one in makes no request (CLI-TUI-0036 (3)). What can be checked without a read is drawn first, with the token the invoice names; the token's read is made when the user goes on to pay, and the screen says before it that a payee who watches a node then learns that this invoice was opened ([CLI-SDK-0046](../../decisions/CLI-SDK-0046.md)) |
| What an invoice's signature says is checked by the SDK and is never the sender's word | the buyer's screen draws signed or not signed from the SDK's check, a wrong signature by its refusal (`QrSignatureInvalid`) with nothing else read; an unsigned invoice is paid only after the user confirmed it on the screen that says so, which sets the SDK's `unsigned_confirmed`; the client never sets it by itself (CLI-TUI-0036 (2)) |
| Nothing is chosen for the person: not among several classes, not between a taxed and an untaxed payment (PTX-0015) | the screen draws every class the SDK's offer holds, each with its mode and bounds, whether an untaxed payment is offered, the price and whether it may be edited; no row is pre-selected, also where one class alone is offered, and confirm is not live before the choice (CLI-TUI-0036 (2)); a retired class is drawn as retired |
| The signing screen shows every named field and the quote before anything is signed, and confirm counts only after each line was drawn ([CLI-TUI-0002](../../clients/scaas-tui.md#CLI-TUI-0002), [CLI-TUI-0008](../../clients/scaas-tui.md#CLI-TUI-0008)) | the lines are the SDK's review, all of them: the amounts, the class with its bounds, the accounts, the auditor, who reads the reference, the warnings, the fit against the chain's limits where the SDK gives one. On routes Z and ZP the payment is prepared only with the `confirm` word of the review the user saw; a review whose `changes` are not empty is drawn with each change (what it was, what it is) before confirm is live. On route P a changed value is the SDK's `pqz_tax_reread`, drawn the same way, and built on only after `pqz_tax_confirm` |
| A payment already paid, or one whose operation may still land, is the SDK's to tell (`PayIdPaid`, `PaymentLanded`, `LaneCommitted`, `PaymentNonceSpent`; the review's `warning.live` and `paid`) | drawn as the SDK names it, each operation that may still land with its last block; a row that may still land is never drawn as failed, and no second payment of a reference is offered around the refusal. Where the SDK asks for the person's word that a reference is already paid, the screen names those operations and takes the word there |
| A payment has one id for every try of it | the client's id of a payment is made once, kept with its row and given again on every retry; a new payment has a new id (CLI-TUI-0036 (7)) |
| A payment from a note shows, beside a balance payment's lines, the public fee with its relayer, the change and whom it pays, what the chain will show, and at most how many deposits can have funded it ([PPX-0050](2026-12-22-pqz-pool-taxed-payment.md#PPX-0050) for PQZ; the Zether pool spec's §6.2) | those lines are in the review; where the SDK says the wallet waits for the person (`warning.deposits`), confirm is not live until the user answered on that line. The gateway is the default; the user's own account sends only on the confirmation that names the link, which the client never fills ([CLI-TUI-0034](../../decisions/CLI-TUI-0034.md) (8)) |
| Whether a payment fits is decided at send time ([ZTX-0030](2026-12-22-zether-taxed-payment.md#ZTX-0030), [ZPX-0014](2026-12-22-zether-pool-taxed-payment.md#ZPX-0014)) | a payment that does not fit is the SDK's refusal with its figures, drawn by its name; a client computes no fit and offers no smaller form by itself |
| Text the client did not write passes its filter before it is drawn ([CLI-TUI-0005](../../clients/scaas-tui.md#CLI-TUI-0005); the pools' specs, the same row) | every field of an invoice is the other party's text, signed or not: a reference, a name, a memo of a chat's request. Each is drawn filtered and bounded as a token's name is; an escape sequence, a bidirectional control or a line break in one changes no other line of the screen and no line of the review |
| A refusal is shown by its code ([CLI-TUI-0005](../../clients/scaas-tui.md#CLI-TUI-0005)) | the names of the tax rule, of the invoice and of the read (`TAX_…`, `PAY_…`, `Qr…`), `TaxReadUnconfirmed`, `PreparedStale`, `InvoiceUnsigned`, `AuditorNotListed`, `AuditorNotAssigned`, `TokenUncatalogued`, `PqzOpeningUnsupported`, `TX_EXCEEDS_CHAIN_LIMIT`, and the pool's |

## 4. The seller's match (SPECIFIED)

| Existing rule | For the seller's screens |
|---|---|
| The SDK compares a received payment with what the invoice meant, line by line | the match is drawn as the SDK answers it. Route Z (`ZetherTaxMatch`): the net, the class and the reference each as matching or not, and `paid`. Route P (`TaxSellerMatch`): `paid`, each difference by its name (`TaxDifference`: the reference, the amount, the amount not opened, the class, the terms not read, the tax), the class the payment landed in with its terms, and what is known of the tax under its name (`TaxKnown`: exact, opened, within two bounds, unknown), a bound never drawn as one figure |
| A payment in another class is one the seller does not deliver against, as one of a wrong amount | a payment is drawn as paying an invoice only where the SDK's `paid` is true; any other is drawn with its differences and never as paid, short or partly paid by a word of the client's (CLI-TUI-0036 (5)) |
| Nothing decrypts a ciphertext someone else chose and lets them learn anything of the result ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md); [PPX-0051](2026-12-22-pqz-pool-taxed-payment.md#PPX-0051)) | a match, an opened amount, a reference out of an envelope, an envelope that did not open and a credit that did not open are shown on the device and start nothing: no request, no message to the buyer, no receipt, no write, no timer (CLI-TUI-0036 (6)). A credit the SDK reports as refused or unopened is drawn by its place, never as an amount and never as 0 |
| The seller records what it handled | the place a list was read up to and the seller's mark that an invoice was served are the client's own, kept apart for each user profile, with no secret and no amount; lost, they are rebuilt by reading the list from its start (CLI-TUI-0036 (8)) |

## 5. The lists from state (SPECIFIED)

| Existing rule | For the lists |
|---|---|
| One call per scheme lists a UA's received credits from state, oldest first, from a place the caller gives, and says where it stopped and whether it reached the end ([PFS-0005](2026-12-27-payment-from-state.md#PFS-0005)) | the received list is drawn in that order, per scheme, with for each credit what the call gives (its origin, its reference, its leg, its amount or that it did not open, and for a taxed payment its role, `payId` and class); "more" is the user's request for the next call; the list says whether it reached the end and at which block it was read. The screen is built on the calls of PFS-0005 and waits for them: a list of taxed credits alone, or of a range of blocks, is not drawn in its place (controller call 2026-12-28) |
| A sender lists its own taxed payments ([ZTX-0033](2026-12-22-zether-taxed-payment.md#ZTX-0033); `pqz_tax_sent`) | the sent list is drawn from the call, per scheme; a payment made from a pool is not in a balance's sent list and is drawn on the pool's screen |
| Reads that feed a decryption come from the caller's list of nodes, never mixing nodes, a discovered node only under the majority option with three nodes or more ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)) | the list draws which nodes served it, as the call answers; a refusal for too few nodes is drawn by its code and the client retries nothing by itself |
| The time a list takes to read can tell a node how long the amounts took to find (`zether_tax_sent`'s note) | [CLI-TUI-0037](../../decisions/CLI-TUI-0037.md): the next page, the same list again and every other control of the view that asks a node become live one fixed step after the page's request on the device's clock, or at the next multiple of the step where the page took longer; never at its return. The page's rows are drawn when it returns. The same for the received lists, whose amounts their payers chose |
| A client scans a pool only when the user asks, and notifies no received note ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (3), (4)) | the same for these lists (CLI-TUI-0036 (4)): read on the user's request on that screen; not when the profile or the view opens, not on an interval, not on an event; no notice of a received payment outside the list's own view |
| No secret on screen, in scrollback, on the clipboard or in a log ([CLI-TUI-0004](../../clients/scaas-tui.md#CLI-TUI-0004)) | an invoice's `salt` and an opened reference are copied only by the user's act and, as amounts, are in no log line |

## 6. What a client still lacks from the layers below

Found while reading `dev` at `17739fc16`. **A screen that needs one waits for it and is not approximated before**
(controller call 2026-12-28): no invoice as a file in place of its carrier, no class typed in place of the offer.

| Gap | Needed by | Made by |
|---|---|---|
| No code reads or writes a `pay-request`'s wire form (the crate `scaas-qr` of [CLI-QR-0001](../../decisions/CLI-QR-0001.md) does not exist), so no SDK call takes a carrier (the QR's text, the chat's payment request) and returns the invoice's named fields, or builds the carrier from an issued invoice | taking an invoice in and handing one over, every route | [the SDK's client calls](../plans/2026-12-28-sdk-client-calls.md), Part 1 |
| No SDK call issues a seller's invoice for a PQZ token (`zether_tax_invoice` has no PQZ twin), though [the PQZ taxed payment](2026-12-22-pqz-taxed-payment.md) §6.5 specifies one | the seller's invoice, routes P and PP | the same, Part 2 |
| No SDK call returns the offer of a Zether invoice (the classes it can be paid in, whether untaxed is a choice, the price); `pqz_invoice_offer` has no Zether twin | the buyer's choice, routes Z and ZP | the same, Part 3 |
| `zether_received`, `pqz_received` | the received list from state | Task A4 of `payment-from-state-readers` |
| The taxed payment from a PQZ note | route PP | Task 25 of lane `pqz-pool-l6-s` |

### 6.1 What those calls owe a client (SPECIFIED)

What no spec below stated and a client's screens stand on is five rules of the SDK, each its own entry (controller
calls, owner: no); their text is there and nowhere else:

| Rule | Says |
|---|---|
| [CLI-SDK-0043](../../decisions/CLI-SDK-0043.md) | one reader for both carriers: bounded, asking nothing, never answering a signature as valid, a chat's sender never the signer |
| [CLI-SDK-0044](../../decisions/CLI-SDK-0044.md) | text in an invoice is data |
| [CLI-SDK-0045](../../decisions/CLI-SDK-0045.md) | the carrier's builder writes only what was issued |
| [CLI-SDK-0046](../../decisions/CLI-SDK-0046.md) | an invoice is checked without a read first; the token's read only when the user goes on to pay; what that read tells a payee who watches a node |
| [CLI-SDK-0047](../../decisions/CLI-SDK-0047.md) | making a seller's invoice tells a node nothing of the sale |

## 7. What a view-model contract carries for these screens (SPECIFIED)

For scaas-app's view-model contract ([CLI-TUI-0019](../../decisions/CLI-TUI-0019.md)), which is that repository's;
each item is a rule above read for a contract.

1. Four routes, each its own view models; no model, list or figure holds two.
2. An invoice's view model: the named fields, signed or not signed as the SDK checked it, and no class.
3. The buyer's choice: every class of the SDK's offer with its mode and bounds, the untaxed choice where offered,
   the price and whether it may be edited; **no default selection**; confirm reads "a choice was made".
4. The review: every line of the SDK's review and each change of a new read, with "every line drawn" as state the
   confirm reads; the SDK's `confirm` word passed on unchanged; the unsigned invoice's confirmation as its own step.
5. A payment's row: the SDK's states, the client's one id for every try, each operation that may still land; no
   state of the client's own.
6. The seller's match: the SDK's answer field by field; `paid` only as the SDK's; a bound as a bound.
7. The lists: per scheme, the SDK's order, where the read stopped, whether it reached the end, the block, the
   nodes that served it; "more" and "read" as actions of the user, live by CLI-TUI-0037's clock and never at a
   page's return; no interval and no read at open.
8. No notification field, channel or payload for a received payment.
9. No field that a match, an opened amount or an opened reference fills and that a service outside the device
   reads; no action that a match starts.
10. What was handled: a place in a list and a mark on an invoice, per user profile, without amounts.
11. The second auditor's lines ([SAU-0071](2026-12-27-second-auditor.md#SAU-0071)) join these view models when it
    is built; nothing of it is in them before.

## 8. Tests (SPECIFIED)

In `clients/scaas-tui` once it is in `dev`, each route in its own test file, over the SDK's fakes; each negative
with its positive control and one mutant through `scripts/mutant_guard.py`. Names are the build's.

| Test | Fails when |
|---|---|
| Routes apart | a form, a list or a figure holds two routes; a Zether payment is drawn on a PQZ view |
| No choice made | a class, the untaxed payment or a price is pre-selected, with several classes or with one; confirm is live before a choice; an unsigned invoice is prepared without the user's confirmation on its line (confirmed as the control) |
| Every line and every change | a line of the SDK's review is missing when confirm is live; a review with changes is confirmed without each change drawn; the payment is prepared with another `confirm` word than the drawn review's; on route P a build follows a reread without `pqz_tax_confirm` |
| What may still land | a row that may still land is drawn as failed; a second payment of the reference is offered past `LaneCommitted`; a retry is given a new id (the same id as the control) |
| Paid is the SDK's word | a payment is drawn as paid with `paid` false, one case for each difference; a bound of the tax is drawn as one figure; an unopened credit is drawn as an amount or as 0 |
| Nothing after a match | with every outward client replaced by a recorder: the requests after a list that held a matching payment differ from those after one that held none, or after an envelope that opened and one that did not; a message, a receipt or a write follows a match without the user's act |
| Lists on request | a list is read when the profile or the view opens, on an interval or on an event; the next page is asked without the user; a received payment writes anything outside the list's view |
| The next request's moment (CLI-TUI-0037) | on a fake clock, two worlds that differ only in the amounts of the list (and so in how long the fake read takes, both under one step): the moment "more" and "read again" become live differs, or the times of the next requests in the recorder differ; a read longer than one step opens them elsewhere than at the next multiple; a control is live at the return; the client sends a queued request by itself at the boundary. One case each for the sent and the received list of each family. Also, each its own case: two worlds on the two sides of a step (one read of 9 s, one of 11 s): the next request is possible at 10 s in the first and at 20 s in the second and at no other moment, which is the whole steps CLI-TUI-0037 (7) accepts, and a difference finer than a step fails; the step differs between two chains, two views or two answers, or is read from a setting; cancel, a row's opening or leaving the view is not live before the boundary, or the answer is drawn only at the boundary; a view opened while a step runs sends its opening request before the boundary, or never; a waiting control is not drawn as waiting with the seconds left, or its line differs between the two worlds |
| Taking an invoice in (CLI-TUI-0036 (3), CLI-SDK-0046) | with every outward client replaced by a recorder: the recorder is not empty after an invoice was taken in from a QR text, a file or a chat's request, or after its check without a read was drawn, and before the user went on to pay (that act's read as the control); the token is not on screen before that read; the line that a watching payee learns of the opening is missing; an invoice with a wrong signature makes any read |
| What was handled (CLI-TUI-0036 (8)) | the kept file holds a field beyond a place in a list and a mark on an invoice, an amount or a secret among them; with the file removed, the list read from its start does not give the same view; one profile's file is read for another |
| Hostile text | an invoice field with an escape sequence, a bidirectional control or a line break reaches the terminal unfiltered, moves another line of the screen, or changes a line of the review (a plain field as the control) |
| No format in the client | the crate holds a parser or a builder of a carrier (the feature tree and a scan of its sources for the carrier's prefix) |
| Secrets | an invoice's `salt`, an opened reference or an amount is in a log line or, without the user's act, in an OSC 52 sequence |
