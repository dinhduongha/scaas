# The SDK calls the clients lack: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-28). Not reviewed. Written by reading `dev` at `17739fc16`; nothing was built
or run. Everything cryptographic it touches is **UNAUDITED**. Zether ≠ PQZ: Parts 2 and 6 are PQZ's, Parts 3 and 5 Zether's, and Part 4 names each pool's call apart.

**Goal:** six things an end-user client needs and the SDK does not give, so that no screen is built on a stand-in
(controller call 2026-12-28): an invoice's carrier read and built; the PQZ seller's invoice; the offer of a Zether
invoice; the text of the Zether pool's view-key import notice; the size and the progress of the Zether pool's
reference-string load; the review's line of what an `OFFCHAIN` PQZ token's verifier learns.

**What it does not build:** no screen; no contract, node or statement change; no byte format that a spec does not
already fix; of the QR format, only what an invoice needs (Part 1 says which part of
[the QR spec](../specs/2026-11-28-qr-payloads.md) that is; its other kinds, its image layer and its bulk stay
SPECIFIED, with their own round); the chat's content type itself, which is the chat core's.

**Specs (the authority).** No new spec. Each part builds a rule that exists; five of them are entries written with
this plan (CLI-SDK-0043 to CLI-SDK-0047, controller calls, owner: no):

| Part | Rule | Where |
|---|---|---|
| 1 | the `pay-request` and its canonical form, bounds, safety and vectors | [CLI-QR-0001](../../decisions/CLI-QR-0001.md), [CLI-QR-0002](../../decisions/CLI-QR-0002.md), [CLI-QR-0003](../../decisions/CLI-QR-0003.md), [CLI-QR-0007](../../decisions/CLI-QR-0007.md), [CLI-QR-0008](../../decisions/CLI-QR-0008.md); the QR spec's §2, §3.2, §4, §7, §9, §10; the chat's [payment request](../../clients/pqchat-core.md#payment-request) |
| 1 | the reader, an invoice's text, the builder | [CLI-SDK-0043](../../decisions/CLI-SDK-0043.md), [CLI-SDK-0044](../../decisions/CLI-SDK-0044.md), [CLI-SDK-0045](../../decisions/CLI-SDK-0045.md) |
| 2 | what making an invoice tells a node | [CLI-SDK-0047](../../decisions/CLI-SDK-0047.md) |
| 3 | the check without a read, the offer, what its read tells | [CLI-SDK-0046](../../decisions/CLI-SDK-0046.md) |
| 6 | what an `OFFCHAIN` token's verifier learns, in the review | PQP-0114, in [the PQZ pool's L3 spec](../specs/2026-11-30-pqz-anonymity-ua-rs.md); [CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (7) |
| 2 | the seller's invoice of a PQZ token | [PTX-0015](../specs/2026-12-22-pqz-taxed-payment.md#PTX-0015); the PQZ taxed payment's §6.5 ("a second call makes a seller's invoice") |
| 3 | the buyer names the class; nothing is chosen for the person | PTX-0015, as [the Zether taxed payment](../specs/2026-12-22-zether-taxed-payment.md) takes it; [ZTX-0005](../specs/2026-12-22-zether-taxed-payment.md#ZTX-0005) for its read |
| 4 | the import's notice | ZAP-0087, in [the Zether pool's L3 spec](../specs/2026-11-30-zether-anonymity-ua-rs.md) |
| 5 | the reference string, fetched once a process, its progress shown | ZAP-0078, in [the Zether pool's SDK spec](../specs/2026-11-30-zether-anonymity-sdk.md); [CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (8) |

**Tech stack:** Rust 1.100.1; `clients/clientkeys` (the JS reference that generates the QR vectors); Python 3
stdlib (the mutant runner).

**Branch:** `sdk-client-calls`, its own worktree from `dev`. Commits local, by explicit path; no push and no merge
by an agent.

## What it waits for

Nothing that is not in `dev`, for its design. **For five files it shares with the readers' branches of
`payment-from-state`** (read 2026-12-28 at `payment-from-state-readers-2-new` `52bfd8a78`): the CLI's call table
(`clients/scaas-cli/src/calls.rs`), the bindings' list and the bindings (`clients/scaas-sdk/src/binding_list.rs`,
`binding.rs`), the confidential module's root (`confidential/mod.rs`) and the file that holds the Zether seller's
invoice (`confidential/zether_tax_seller.rs`). A task whose commit touches one of them (the CLI and binding steps
of every part; Part 3's place beside the seller's calls) is committed after those branches are in `dev`, or is
rebased over them once: the list is read again then. Every other step (new files: the format core, the vectors,
the new calls' own modules and tests) runs beside them. **Part 6 alone waited for the PQZ pool's L6** in `dev`, whose lanes changed the pool's SDK files the
line is written in; it is in `dev` since pull request 226 (`79bb4c000`), so Part 6 waits for nothing. No part waits for the second auditor.

## Global constraints

- AGENTS.md in full; heavy commands through `scripts/capped`, foreground.
- **Explicit parameters:** named, typed fields in and out; no packed bytes holding several fields. The only `bytes`
  are a carrier's canonical bytes (one crypto-free object the format fixes) and a signature.
- **Bound every untrusted decode, by length and by depth,** before it allocates (CLI-QR-0003).
- **No decryption oracle, no act:** none of these calls decrypts anything; none starts a request, a write or a
  message because of what it read.
- **Byte formats change everywhere at once:** the QR vectors are generated by `clientkeys` and read by every reader
  (CLI-QR-0008); no reproducer is edited alone.
- **One signer:** `ua-rs` signs; the SDK calls it (the payee's signature of an invoice is built there already).
- Plans state properties, not signatures: call, type, flag and test names below are the twins' where a twin
  exists, and the build's otherwise.
- Red first; each negative with its positive control, one change at a time; one mutant list a part through
  `scripts/mutant_guard.py`.
- Each part: its CLI command and its binding entry **where its twin has one**, under the CLI's and the bindings'
  own both-ways checks.
- Gates per part: the SDK's suite in the cells it touches, clippy, `cargo deny`; the CLI's suite; the vectors'
  `--check`; `scripts/format.sh --check`; `docs_check.py check` and `paths`. The matrix once at the round's end on CI.
  No `pqz-gate`: nothing under `pqz-core` moves.

## Part 1: an invoice's carrier, read and built

Today: `ua-rs` builds and checks the payee's signature of an invoice from the request's named fields
(`clients/ua-rs/src/facade/pay_request.rs`); its wire form is not built, and the crate `scaas-qr` does not exist.
A client can therefore neither hand an invoice over nor take one in.

### Task 1.1: The format core, for a `pay-request`

**Required properties:** the crate of CLI-QR-0001, its format core only (no image library, no SDK, no `ua-rs`;
builds for `wasm32-unknown-unknown`); of the payload kinds, `pay-request` with every field §3.2 gives it, the
taxed invoice's among them; the canonical bytes and both URI forms (§4); the split into parts where a signed
request needs it (§5.3) and their assembly; every decode bounded as §7's table says, before it allocates;
unknown or missing fields, a wrong type, a non-canonical encoding and trailing bytes refused by the names of §13;
a payload of a kind the format defines and this round does not build (`receive`, `signed-op`, `link`) is
refused by a name of its own, apart from `QrKindUnknown`, so that a caller can tell a payload this build does not
read yet from a bad one, and so that `QrKindUnknown` keeps one meaning when the kinds are built; the name joins the
QR spec's §13 in the round's docs step, as a spec edit with its review, and no API of the spec is dropped from its
text. **Tests:** the rows of the vectors (Task 1.2), each way; each bound at its limit and one
past it; a fuzz target over every decode path (the spec's §11). **Mutants:** a bound checked after the
allocation; a built-later kind answered `QrKindUnknown`; trailing bytes accepted; a non-canonical map order accepted; depth not counted.

### Task 1.2: The vectors

**Required properties:** `clientkeys` holds the JS reference of what Task 1.1 builds and generates
`smartcontracts/vectors/qr/` for the `pay-request` rows the QR spec's §10 lists (the taxed invoice's rows of
`pay_request.json` that the PQZ taxed payment's tests name among them) with the chain-key table they use;
`--check` regenerates and compares; the Rust crate and the SDK read the same rows and hold no table of their own.
**Tests:** `--check`; one changed byte in a row turns the Rust reader red. **Mutant:** a reader with its own
chain-key row.

### Task 1.3: The SDK's reader and builder

**Required properties** (CLI-SDK-0043, CLI-SDK-0044, CLI-SDK-0045):
- **One reader for both carriers:** the QR's text (either URI form, or a `.scaasqr` text) and a chat's payment
  request (its parts, as the chat core hands them) answer the same named fields, the form the tax calls of both
  families already take as an issued invoice, with the same refusals; the answer says which carrier was read.
- **It asks nothing:** no node, no store, no key; it signs nothing and keeps nothing. Whether the signature holds
  is the existing check's (`zether_tax_invoice_check` and the PQZ offer), not the reader's: the reader answers a
  signature as bytes present or absent and never as valid.
- **Bounded, and text inert:** Task 1.1's bounds first; a text field is answered as bounded bytes, not interpreted,
  not resolved, not fetched; a chat's sender is never answered as the invoice's signer.
- **The builder** takes an issued invoice and answers its carrier, the same bytes for the same invoice, in the
  forms the format has for it; a signed invoice too large for one part is answered in its parts.
- **The public paths of a `pay-request`** are not offered by this call and are refused by name, until their round.

**What it may reveal.** *To a node:* nothing; no request is made. *To a hostile payee or sender,* who wrote the
carrier: nothing by the call itself, since nothing leaves the device; the time a decode takes is bounded by the
format's limits and is seen by no one unless the caller acts on it, which a client does not
([CLI-TUI-0036](../../decisions/CLI-TUI-0036.md) (3)). A refusal names its code and where, never a value of the
carrier. *From the builder:* a carrier holds what the invoice holds, the `salt` of its reference where the format
puts it, and nothing of the seller's device.

**Tests:** the vectors' rows through the SDK, both carriers giving equal fields; a recorder over every outward
client empty after a read and after a build; one case a refusal, each beside its valid control; text fields with
an escape sequence, a bidirectional control, a URL and 64 B of one byte answered unchanged and unfollowed; an
oversized and an over-deep carrier refused before allocation (an allocation counter as the control). **Mutants:**
a request made on read; the signature answered as valid; a chat's sender copied into the signer; a field
truncated silently in place of refused.

### Task 1.4: The crate on CI

**Required properties:** the new crate has its CI job (its tests, clippy, the format check, `cargo deny`), its row
in the change filter so that a change under it or under its vectors selects the job, and its place in the lists
`scripts/format.sh` and the dependency checks read; the `wasm32-unknown-unknown` build of the format core is a
step of that job; the fuzz target is built on every run and is run for a fixed, short budget in the job, with its
corpus kept in the tree and a crash failing the job (a long fuzz run is by hand and recorded under `runs/`); the
vectors' `--check` is a step of the job that generates them. Nothing of it runs only on the builder's machine.
**Tests:** a change to one byte of a vector row turns the job red on CI (shown once on a branch, the row restored).

### Task 1.5: The CLI and the bindings

**Required properties:** the CLI's commands of the QR spec's §8.6 that an invoice needs (`qr pay-request`,
`qr sign-request`, `qr export` in its text forms, `qr import` for a request's named fields), one command an SDK
call, class none but for the signature; a scanned payload never reaches a signature or a submit inside a `qr`
command; every scanned text escaped in the output; the answer that holds a `salt` written as the CLI writes the
Zether invoice's (to a new file, or asked for by name). A binding entry for the reader and the builder, as the
Zether invoice's calls have theirs. **Tests:** the CLI's call-table check, both ways; the bindings' list check;
`--yes` on `qr import` signs and sends nothing.

## Part 2: the seller's invoice of a PQZ token

Today: `zether_tax_invoice` makes one for a Zether token; a PQZ token has no such call, though the PQZ taxed
payment's §6.5 specifies it.

### Task 2.1: The call

**Required properties:** the twin of the Zether call for a PQZ token of a kind with tax classes: the token, the
price or none (the buyer's word), the tax as a rate or as an amount beside a price or neither, the reference
under a salt the call draws fresh from the system's randomness, the payer or none, the expiry or none, signed by
the seller's own key through `ua-rs` or not signed, as the caller asks; it names no class (PTX-0015); the answer
is the same issued invoice the PQZ offer and the PQZ payment take; the scale and expiry rules are PTX-0015's and
are checked here as they are checked on the buyer's side, by the same code. **What it may reveal.** *To a node:*
at most that this address read that token's catalogue row; nothing of the buyer, the price or the reference
(CLI-SDK-0047). *To a buyer:* what the invoice holds. The signature is over the request's typed fields only and is no
use on another chain or token (the format's chain pair). **Tests:** `tax_invoice`'s rows of the PQZ spec read for
the seller's side; the invoice made here accepted by `pqz_invoice_offer` and paid in the SDK's flow test; a salt
that repeats over two calls is a failure; a token without classes refused by name; a recorder shows no request
that carries a field of the invoice. **Mutants:** a fixed salt; a class written into the invoice; signed when not
asked; the price and the tax amount accepted in different scales.

### Task 2.2: The CLI and the bindings

**Required properties:** a command and a binding entry as the Zether invoice's, the answer's `salt` under the
same file rule (the CLI's list of answers that hold one gains the row). **Tests:** the both-ways checks.

## Part 3: the offer of a Zether invoice

Today: `pqz_invoice_offer` answers the classes a PQZ invoice can be paid in; a Zether invoice has no such call,
and the rule behind the offer needs the token's classes from its caller.

### Task 3.1: The check without a read, and the offer

**Required properties** (CLI-SDK-0046):
- **The check without a read,** for each family its own call: the signature (a wrong one refused, nothing read),
  the chain, the expiry, the payer against the buyer, the fields' form; no request. The Zether one exists
  (`zether_tax_invoice_check`); the PQZ pool has it only inside `pqz_invoice_offer` today, and gains its own.
- **The offer of a Zether invoice,** the twin of the PQZ call: every class of the token the invoice can be paid
  in, in the token's order, each with its mode and bounds and whether it is retired; whether an untaxed payment is
  a choice; the price and whether it may be edited; **nothing chosen**, with several classes and with one. It
  reads the token's classes and scale only for an invoice that passed the check, its requests name the token
  alone, and what it answered is read again by the payment's review, which says what changed. It serves a payment
  from a balance and one from a note of the pool alike.
- `pqz_invoice_offer` keeps its answer and is held to the same properties by the same tests.

**What it may reveal.** *To a node:* that this address read that token's terms. *To a hostile payee,* stated as
it is: the token is the payee's choice, so a payee who names a token in one invoice only and watches a node the
buyer reads from learns that this invoice was opened, when and from which address, and, because a wrong signature
makes no read, that its signature was accepted. Nothing of the buyer's choice, balance or keys is in that read.
The SDK does not close this; it puts the read behind the user's act (the caller asks for the offer only when the
user goes on to pay, after the check's answer and the token were shown), and the docs of the call say so.
**Tests:** the offer of each of PTX-0015's cases (a rate, an amount, neither; one class, several, none; a retired
class), on each family; a recorder empty after the check, for a valid and for a wrong signature; a recorder's
trace of the offer equal for two invoices on one token that differ in price, reference and payee; a wrong
signature given to the offer makes zero reads; the offer's classes equal to the review's over the same chain
state, and a class changed between them named by the review. **Mutants:** the single class pre-marked; a retired
class dropped silently; the invoice's payee sent in a read; the check making a read; the offer reading before the
signature was checked.

### Task 3.2: The CLI and the bindings

**Required properties:** a command and a binding entry as the PQZ offer's; for the PQZ check without a read, as
the Zether check's. **Tests:** the both-ways checks.

## Part 4: the text of the Zether view-key import's notice

Today: the PQZ pool's SDK answers the notice to show before an import; the Zether pool's does not, so a client
would hold ZAP-0087's words itself.

### Task 4.1: The call

**Required properties:** the twin of the PQZ pool's notice call: for the scope of an import, the notice to show
before it and before it alone, that the nodes read learn which UA this device watches, at the import and at each
later scan of a shared or full handle; it asks nothing; the import's `told` stays the caller's word that this
text was shown. The words are ZAP-0087's, in one place of the SDK. **What it may reveal:** nothing; no request.
**Tests:** the text for each scope; a recorder empty; the import without `told` still `ConfirmationMissing`
before any read. **Mutant:** a request made by the notice call.

### Task 4.2: The CLI and the bindings, both pools

Read 2026-12-28: the PQZ pool's notice call had neither a CLI command nor a binding entry in `dev`. Read again
2026-12-29: the PQZ pool's L6 landed both (`confidential pqz-anon-view-key-import-notice`, the binding row
`pqz_anon_view_key_import_notice`), so this task builds the Zether pool's command and entry and only checks the
PQZ pool's against the properties below.

**Required properties:** for the Zether pool's notice call and for the PQZ pool's, each under its own name: one
CLI command (class none; it prints the text for a scope and asks nothing) and one binding entry, under the CLI's
and the bindings' both-ways checks; the two pools' texts are not merged into one command or one entry. **Tests:**
the both-ways checks; each command's output equal to its call's answer; a recorder empty. **Mutant:** one pool's
command answering the other's text.

## Part 5: the size and the progress of the reference-string load

Today: `zether_anon_load_reference` answers at its end; the file's size is a constant inside `ua-rs`; a client
that draws the size would hold the number itself.

### Task 5.1: The size and the progress

**Required properties:** a caller can read, without any request, the size of the reference string its build
proves with on a chain, from the same release row and constant the load checks against; while a load runs a
caller can read the bytes received so far, which never exceed that size and never go back; a load that fails
over to another source starts its count again and says so; the progress comes by the SDK's existing way of
telling a caller of a change, or by a read the caller repeats, and is no new channel to anything outside the
process; the load makes the same requests, in the same order and of the same sizes, whether or not anyone reads
its progress; the end, the refusals and the once-a-process rule are unchanged. **What it may reveal.** *To the
file's source:* what the load reveals today and no more, that this address fetched that release's file; reading
the progress adds no request. *To a node of the chain:* nothing. **Tests:** over a fake source that serves in
steps: the count monotonic and equal to the size at the end; the size answered with the recorder empty; the
source's request log equal with and without a reader of the progress; a failover's restart; a second load of the
same release fetches nothing and reports as loaded. **Mutants:** a count above the size; a request that differs
when the progress is read; the size answered from a second constant.

### Task 5.2: The CLI and the bindings

**Required properties:** the CLI's load command prints short progress lines as the repository's runners do (a
start, a line as it advances, the end or the refusal) and its `--json` answer is unchanged at the end; a binding
entry for the size and the progress beside the load's. **Tests:** the both-ways checks; the command's lines over
the fake source.

## Part 6: the review's line of what an `OFFCHAIN` PQZ token's verifier learns

Today (read at `dev` `17739fc16`): PQP-0114's row states the sentence for a request a recipient signs and for a
disclosure; no such line was found in the SDK's reviews of the PQZ pool's operations. The owner's ruling
([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (7)) puts the line in the review before signing, and a client
writes none of its own.

### Task 6.1: The line

**Waits for:** the PQZ pool's L6 in `dev`: met (pull request 226). **Required properties:** the review of every PQZ pool operation whose
request an `OFFCHAIN` token's verifier sees holds one line, under one key, that says what the verifier learns of
that operation, as PQP-0114 states it for the operation; an operation on a `PRECOMPILE` token and one the
verifier does not see hold no such line; the words are in one place of the SDK and name no figure the SDK did
not compute; the line is a review field as the others, so the CLI's review and the bindings carry it with no new
command or entry. Where PQP-0114 has no sentence for an operation the verifier sees, that is a finding for the
PQZ pool's spec and the task stops for it: the SDK invents none. **What it may reveal:** nothing; the line is
text on the device. **Tests:** for each pool operation, on an `OFFCHAIN` token the line present and on a
`PRECOMPILE` token absent; the set of operations with the line equal to the set whose verifier request the SDK
builds (both ways). **Mutants:** the line dropped from one operation; the line drawn for a `PRECOMPILE` token.

## The round's end

- [ ] The matrix on CI on the final tree; the component docs' tags to BUILT only where code and tests are
  (`docs/clients/scaas-sdk.md`, `scaas-cli.md`: files the readers' branches change too, edited after them). In that
  step `scaas-sdk.md` gains one line a rule that links CLI-SDK-0043 to CLI-SDK-0047, whose text stays in their
  entries, and the QR spec's §13 gains Task 1.1's refusal.
- [ ] A `scaas-review` round by readers who did not write it: one area a layer touched (the format core, the SDK,
  the CLI and bindings), a cross-layer area (clientkeys' vectors ↔ `scaas-qr` ↔ the SDK ↔ `ua-rs`'s signature), a
  cryptography area (the payee's signature over the typed fields and what binds it to a chain and a token; then
  Codex on the owner's word) and an adversarial area (a crafted carrier, a hostile invoice text, an invoice made
  to probe which classes a buyer's token has).

## Order

Parts 2 to 5 are independent of each other and of Part 1. In Part 1: 1.1 and 1.2 together, then 1.3 and 1.4, then 1.5.
Each part's CLI and binding task is last and is the one that waits for the shared files. Part 6 is last of all,
after the PQZ pool's L6, which is in `dev`.

## Found while writing (for the controller)

1. **Part 1 is not small.** No QR code exists in the repository but the payee's signature: the crate `scaas-qr`,
   its `pay-request` codec and its vectors are all to build. Taken: the format core for this one kind, by the QR
   spec as written. The other reading: the whole format core in this round.
2. **The chat's payment request is SPECIFIED, not built,** in the chat core. Task 1.3 reads its parts as the spec
   gives them and has no chat to test against but fixtures; a chat that carries an invoice end to end waits for
   the chat core's own task, which no plan holds.
3. **The ids CLI-SDK-0043 to CLI-SDK-0047** are free on every local and remote branch read on 2026-12-28; a branch
   that takes one of them first makes these move at the merge.
