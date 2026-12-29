### CTR-DEX-0006 — Relayer FIXED fee pro-rata, rounds down
- old: RS5-6(relayer-fee) · status: superseded · owner: no · date: 2026-10-08 · normative: — · superseded-by: CTR-DEX-0017

**What it said.** A separate per-order relayer fee (`FeeMode`, `fee`, `feeToken`, `feeRecipient`) was charged pro-rata per fill and rounded down.
**Why.** The owner replaced it with one signed DEX fee rate whose relayer share the DEX pays per its admin split (CTR-DEX-0017).
**Source.** `history/specs/2026-10-03-dex-design.md:407`; `history/specs/2026-10-07-metatx-generic.md` §2 A15, §7 (CTR-DEX-0006 row).
