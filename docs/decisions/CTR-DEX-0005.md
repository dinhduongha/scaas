### CTR-DEX-0005 — FOK is minFill = amount, checked on chain
- old: RS5-4 · status: current · owner: yes · date: 2026-10-08 · normative: contracts/dex.md#CTR-DEX-0005 · superseded-by: —

**Why.** Fill-or-kill is the order's `minFill = amount` with nothing pulled yet, enforced by the token (Path A) or the DEX (Path B, outside legs), so a partial fill can never settle.
**Cost if wrong.** Trusting the book for FOK lets a buggy matcher partially fill.
**Source.** `history/specs/2026-10-03-dex-design.md:404`; `history/specs/2026-10-07-metatx-generic.md` §2 A13, §3 MG-8.1.
