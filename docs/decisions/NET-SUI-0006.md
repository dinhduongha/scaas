### NET-SUI-0006 — Sui DEX atomic PTB batch, no relayer fee
- old: RS7-4 · status: current · owner: no · date: 2026-10-03 · normative: networks/sui.md#NET-SUI-0006 · superseded-by: —

**Rule.** Sui DEX differences from EVM
**Why.** Move has no try/catch, so a batch is one PTB that is atomic as a whole and the relayer dry-runs and drops bad pairs first; new networks carry no relayer fee; balances are held per coin type, so each side needs two accounts.
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 275.
