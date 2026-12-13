### NET-TON-0002 — GRAM per-wallet domain set on chain
- old: CR-R3-7, reorg:Q3 · status: current · owner: yes · date: 2026-10-07 · normative: networks/ton.md#NET-TON-0002 · superseded-by: —

**Rule.** GRAM binds the `signData` domain on chain through a per-wallet domain set.
**Why.** Anyone may relay a `SignedOp`, so an off-chain domain check never runs when a phishing dApp relays its own signed data.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 693; [history/plans/2026-10-07-docs-reorg.md](../history/plans/2026-10-07-docs-reorg.md) line 1217.
