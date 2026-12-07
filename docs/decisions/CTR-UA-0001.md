### CTR-UA-0001 — Refuse BLS keys and signatures at infinity
- old: RS2-18 · status: current · owner: no · date: 2026-10-03 · normative: contracts/accounts.md#CTR-UA-0001 · superseded-by: —

**Why.** BLS keys and signatures at infinity make the pairing trivial; refusing them prevents a fake BLS custody that lets `x` alone spend.
**Cost if wrong.** Accepting infinity lets anyone pass a BLS check.
**Source.** `history/specs/2026-10-03-zether-design.md:618`
