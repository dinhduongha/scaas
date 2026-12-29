### CLI-PQV-0018 — After the confirm, the call is sent on that confirm only within the reviewed quote; else a second confirm
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: clients/pqvault-core.md#CLI-PQV-0018 · superseded-by: —

**Rule.** (Summary; normative [pqvault-core.md](../clients/pqvault-core.md#CLI-PQV-0018).) After `confirm`, a front-end sends
the signed record's call if the fresh quote is within the reviewed quote (the same payer, a `max_cost` at most the reviewed
`max_cost`); otherwise it shows the fresh quote and asks a second confirm before sending. Nothing is sent without one.
**Status.** BUILT, UNAUDITED: `pqvault-core` `Confirmed::within_review()` and `Confirmed.reviewed`; front-ends hold the
second confirm.
**Why.** The user agreed to a cost; a simulation after the signature can find a higher one or another payer, which the user
has not seen.
**Cost if wrong.** A payment above what the user reviewed; or a second confirm the user finds needless (only when the cost
rose, the payer changed or the review was unquoted).
**Source.** Owner ruling 2026-11-27 on the open point D-6 of the Fable review of `pqvault-ui-rules` (relayed by the
coordinator); [CLI-SDK-0036](CLI-SDK-0036.md).
