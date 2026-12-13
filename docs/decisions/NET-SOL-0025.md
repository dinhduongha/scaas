### NET-SOL-0025 — Every signing client honours lane horizon
- old: RS12-24 · status: current · owner: no · date: 2026-10-07 · normative: networks/solana.md#NET-SOL-0025 · superseded-by: —

**Rule.** Every signing client honours the lane horizon
**Why.** The chain cannot see when an op was signed, so a client that signs two ops on one lane more than 30 days apart lets the later one run after a prune (the gap found for Aptos, NET-APT-0024).
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 744.
