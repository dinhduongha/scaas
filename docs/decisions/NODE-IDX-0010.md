### NODE-IDX-0010 — The node indexes a confidential token's auditors and answers three questions from the index
- old: — · status: current · owner: no · date: 2026-12-25 · normative: node/indexer-feeds.md#NODE-IDX-0010 · superseded-by: —

**Rule.** (Summary; normative [indexer-feeds.md](../node/indexer-feeds.md#NODE-IDX-0010).) Per registered token the indexer
keeps the auditor list and the assignments from their events and each entry's auditor and flag from the entry's record in
state, with the blocks it has read without a gap. Three routes on the gateway listener answer "the listed auditors",
"members of a group" and "entries of an auditor" in named fields, pages of at most 500, each with the blocks it covers.
Any caller the listener admits may read them.
**Status.** The index BUILT on EVM (node store v4, `671d6403e`), UNAUDITED; the routes SPECIFIED. Entries of a second auditor and the
two words read first (SAU-0072, SAU-0038) SPECIFIED (code on branch `second-auditor-node`, not run) in the store and the indexer (node store v6), UNAUDITED, no route.
**Why.** The list has no enumeration in state ([ABS-0012](../superpowers/specs/2026-12-24-auditor-by-sender.md#ABS-0012)), so
a wallet that lets its user pick an auditor, and an auditor that looks for its entries, need an index; the store's
queries existed with no route. The readers are wallets and auditors' tools, which have no job API key
([NODE-ADM-0006](NODE-ADM-0006.md)), so the routes are the gateway's. No reader is restricted because ABS-0007 and ABS-0012
restrict none and every answer is already in the token's public events and unkeyed views.
**Cost if wrong.** A reader that takes the index for the authority: an item is checked against the token's views before it
is relied on, and an auditor's reader takes an entry's record as ABS-0008 states it.
**Source.** The auditor-by-sender spec's ABS-0012 ("The indexer keeps the list, the assignments and each entry's auditor
and flag, and answers …"); the routes, their fields and bounds are the spec writer's (2026-12-25; the owner may override).
