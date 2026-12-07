### CTR-AS-0011 — Merkle distributions from a node-indexed snapshot
- old: R210 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/asset-suite.md#CTR-AS-0011 · superseded-by: —

**Why.** Distributions are Merkle claims from a node-indexed snapshot, so gas scales with claimants, not holders.
**Cost if wrong.** On-chain iteration over holders does not scale and can be griefed.
**Source.** `history/specs/2026-10-06-asset-suite-design.md:155`
