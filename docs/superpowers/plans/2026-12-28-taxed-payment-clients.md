# The taxed confidential payment, L7 (clients) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-28). Not reviewed. The spec is SPECIFIED; nothing of it is built in any
client. Everything cryptographic below this layer is **UNAUDITED**. Zether ≠ PQZ and a balance ≠ a pool: four
parts, each its own branch and its own tests.

**Goal:** in `clients/scaas-tui`, the screens of the taxed confidential payment on each of its four routes (the
seller's invoice, the buyer's payment with its class and terms, the seller's match, the lists from state), with
the tests of the spec's §8; for scaas-app, which is another repository, the list of the spec's §7 handed over.

**What it does not build:** nothing in scaas-app's repository and nothing for the browser; no SDK call (each gap of
the spec's §6 is a finding for its layer, and the task that needs it waits); no carrier format, parser or builder
in a client; nothing of the second auditor ([SAU-0071](../specs/2026-12-27-second-auditor.md#SAU-0071): its own
plan, after it is built); the public taxed payment of the regulated kinds, which is a form of the token.

**Spec (the authority):** [the taxed payment's clients](../specs/2026-12-28-taxed-payment-clients.md), with
[CLI-TUI-0036](../../decisions/CLI-TUI-0036.md); read with it the four specs it names, the two pools' client specs
(§23.14a, §28.14a) and [scaas-tui.md](../../clients/scaas-tui.md). No spec is reopened here.

**Tech stack:** Rust 1.100.1, ratatui and crossterm at the TUI's pins; Python 3 stdlib (the mutant runner).

**Branches:** `tax-clients-z`, `tax-clients-p`, `tax-clients-zp`, `tax-clients-pp`, each its own worktree from
`dev` when its part's waits are met. Commits local, by explicit path; no push and no merge by an agent.

## What each part waits for

| Part | Route | Waits for | Of it, in `dev` today |
|---|---|---|---|
| Z | from a Zether balance | `clients/scaas-tui` in `dev` ([its plan](2026-12-28-scaas-tui-onto-dev.md)) | every SDK call but the three gaps below |
| P | from a PQZ balance | the same | the same |
| ZP | from a note of the Zether pool | Part Z; the Zether pool's screens ([its plan](2026-12-09-zether-anonymity-l7.md)) | its SDK calls |
| PP | from a note of the PQZ pool | Part P; the PQZ pool's screens ([its plan](2026-12-09-pqz-anonymity-l7.md)); the PQZ pool's L6 with Task 25 of its lane S | nothing of the route |

**The gaps of the spec's §6, by the task that waits for each:** the carrier calls (Tasks Z2, Z3, P2, P3: until they
exist an invoice enters and leaves as a file of the SDK's own named-field record, the form the CLI's
`zether-tax-invoice` writes to a new file, and no QR or chat carrier is offered); the PQZ seller's invoice call (Task P2 whole); the Zether offer call (Task Z3's choice
of class: until it exists the form takes the class the user types and draws the SDK's review of it, and the list
of classes is not drawn); the received list from state (Tasks Z5, P5: built first on the calls in `dev`, with the
limit said on the screen, and moved to the state walk when Task A4 of `payment-from-state-readers` is in `dev`).
A controller call (the owner may override): the parts start on what exists and say on the screen what is missing,
not wait whole for the gaps.

## Global constraints

- AGENTS.md in full; heavy commands through `scripts/capped`, foreground.
- **A client draws; it decides nothing** (the spec's §1). A default, a retry, a read or a timer a screen would add
  is refused in review.
- **No decryption oracle:** nothing another party can observe follows from a match, an opened amount, an opened
  reference or a list's content (CLI-TUI-0036 (4), (6)).
- **Routes apart** in files, tests and golden frames.
- Red first; each negative with its positive control, one change at a time. One mutant runner a part, through
  `scripts/mutant_guard.py`, a list per task; the guard refuses a target that differs from `HEAD`.
- Plans state properties, not signatures: screen, file, key and test names are the build's.
- Gates per task: the TUI's own suites in the part's feature cell and the default cell, clippy, the golden frames
  it moves (old → new in the commit); `docs_check.py check` and `paths`; the matrix once at the part's end on CI.

## Part Z: from a Zether balance

### Task Z1: The entries assigned

**Required properties:** every entry and call of the route is offered by a task of this part or named with why not
in the TUI's entry check (`review_complete_both_ways`), both ways. **Test:** that check, red before. Mutant: one
call dropped from the table.

### Task Z2: The seller's invoice (the spec's §3 rows 1, 2)

**Required properties:** the form holds the invoice's fields and no class; the made invoice is drawn field by
field with signed or not signed; signing is the user's choice on the form, through the review; the `salt` is drawn
on the invoice's own view only and is kept with the invoice for the match; the invoice leaves as the SDK writes it.
**Tests:** a class field absent; the `salt` in no other frame and no log line; an invoice signed only where chosen.
Mutants: the `salt` logged; a default class added; signed by default.

### Task Z3: The buyer's payment (the spec's §3 rows 3 to 8, 10, 11)

**Required properties:** the signature state from `zether_tax_invoice_check`, a wrong one refused with nothing
read; the unsigned invoice's confirmation as its own step; no choice pre-selected; the review complete, with each
change of a new read drawn before confirm is live, and the payment prepared with the drawn review's `confirm`
word; what is already paid or may still land drawn as the SDK names it; one id for every try. **Tests:** the
spec's §8 rows "no choice made", "every line and every change", "what may still land". Mutants: a class
pre-selected; confirm live with a change undrawn; another `confirm` word passed; a retry with a new id; a live row
drawn as failed.

### Task Z4: The seller's match (the spec's §4)

**Required properties:** the match drawn as `zether_tax_match` answers; paid only where the SDK says so; nothing
follows a match; the handled place and the served mark in the client's own configuration, for each user profile.
**Tests:** §8 rows "paid is the SDK's word", "nothing after a match". Mutants: paid drawn on a class mismatch; a
request added after a match; an unopened credit drawn as 0.

### Task Z5: The lists (the spec's §5)

**Required properties:** the sent list from `zether_tax_sent` and the received list from `zether_tax_credits`,
each read on the user's request, page by page on the user's request, with where it stopped, whether it reached
the end and its block; the limit of the received list said while it is the taxed credits alone; moved to
`zether_received` when that call is in `dev`, in a commit of its own that removes the limit's line. **Tests:** §8
rows "lists on request", "the limit said". Mutants: a read at open; the next page asked by itself; the limit's
line dropped before the state walk is used.

### Task Z6: The local end-to-end, the docs, the part's end

**Required properties:** on anvil with a kind 10 token: an invoice made, taken in, paid, found in the seller's list
and matched as paid; a second payment in another class matched as not paid. Docs to BUILT only where code and
tests are. The part's matrix on CI, then a `scaas-review` round by readers who did not write it (the client layer,
a cross-layer area SDK ↔ TUI, a cryptography area: that the crate holds none, an adversarial area: a buyer who
watches the seller's client for a reaction, a seller's invoice with hostile text).

## Part P: from a PQZ balance

Tasks P1 to P6 are Part Z's, read for PQZ, with these differences and nothing shared in code beyond what the TUI
already shares between its two confidential families:

- **P2** waits whole for the SDK's call that issues a PQZ seller's invoice.
- **P3:** the offer is `pqz_invoice_offer`'s, so the list of classes is drawn from the start; the fit is
  `pqz_tax_fit`'s, drawn before the proof; a changed value is `pqz_tax_reread`'s list, and no build follows it
  before `pqz_tax_confirm`; the word that a reference is already paid is taken on the line that names its
  operations. Mutants added: a build after a reread without the confirm; the fit computed in the client.
- **P4:** the match is `pqz_tax_seller_match`'s: each difference by name, the landing's class with its terms, the
  tax under its name. Mutants added: a bound drawn as one figure; "terms not read" drawn as a match.
- **P5:** the received list is `pqz_tax_received` over a range of blocks, the range said on the screen, until
  `pqz_received` is in `dev`.
- **P6:** on the local PQZ chain, not anvil (anvil has no PQZ precompile).

## Part ZP: from a note of the Zether pool

### Task ZP1: The payment on the pool's withdraw screen

**Required properties:** offered beside the withdraw, for a note the pool's view draws as `Spendable`; Part Z's
Task Z3 holds for the invoice, the choice and the review, read with `zether_anon_tax_review` and
`zether_anon_tax_pay`; the review's lines of the note's side all drawn (the public fee and its relayer, the
change and whom it pays, what the chain will show, at most how many deposits can have funded it); where the SDK
says to wait for the person, confirm waits for the answer on that line; the gateway the default, the own account
only on the user's confirmation of the link; a retry is the same two calls under the same id, each a review of
its own beside every attempt that can still land. **Tests:** Part Z's for the shared rows; the deposits line
answered before confirm; the link's confirmation never set by the client; two attempts drawn live. Mutants: the
deposits line skipped; the link confirmed by default; a retry under a new id.

### Task ZP2: The paid and received rows of the pool's scan

**Required properties:** the taxed payments made from notes and those credited to the UA are drawn from the
pool's scan, on the user's request as that scan is, on the pool's screen; none in a balance's list. Mutant: a
pool payment added to the balance's sent list.

### Task ZP3: The local end-to-end, the docs, the part's end

As Task Z6, with a note as the source.

## Part PP: from a note of the PQZ pool

Not planned in tasks now: its SDK operation is not in `dev`, and a plan written against a draft names calls that
move. When Task 25 of lane `pqz-pool-l6-s` is in `dev`, this part is written as Part ZP read for PQZ, with what
[PPX-0060](../specs/2026-12-22-pqz-pool-taxed-payment.md#PPX-0060) adds (one operation of two transactions, three
with the auditor link: each owed step drawn as owed and started by the user, as the PQZ pool's screens draw them).

## The list for scaas-app

Written: the spec's §7. Left: its review, and the handover as the TUI spec's Q-T3 hands such lists.

## Open points for the owner

1. **Start on what exists, or wait for the gaps.** Planned: start, with the missing part said on the screen (an
   invoice as a file until the carrier calls exist; the received list with its limit until the state walk). The
   other reading: Parts Z and P wait for the three SDK gaps and for Task A4, and no screen is built twice.
2. **The three SDK gaps of the spec's §6** (the carrier calls, the PQZ seller's invoice, the Zether offer) are in
   no plan. They belong to L4 of the two taxed payments; the owner says who takes them and when.
3. **A seller's receipt.** CLI-TUI-0036 (6) lets nothing follow a match by itself. A seller that wants a receipt
   sent to the buyer sends it by its own act. If an automatic receipt is wanted, it is a rule to write with its
   own analysis of what it tells the buyer, not a client's default.
