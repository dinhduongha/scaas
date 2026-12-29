### CTR-AS-0008 — Regulated checks at the shape step and in _update
- old: R207 · status: current · owner: yes · date: 2026-10-08 · normative: contracts/asset-suite.md#CTR-AS-0008 · superseded-by: —

**Why.** Regulated checks sit at the pipeline's shape step and in `_update`, which also covers self-calls and `mtxTrade`, so every path (direct and meta-tx) is covered and a failing transfer costs the relayer only the cheap prefix.
**Cost if wrong.** A check in one path only is bypassed through the other.
**Source.** `history/specs/2026-10-06-asset-suite-design.md:126`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-1.
