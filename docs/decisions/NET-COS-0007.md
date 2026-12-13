### NET-COS-0007 — instantiate2 genesis salt; duplicate chain-id refused
- old: R9-4 · status: current · owner: no · date: 2026-10-07 · normative: networks/cosmos.md#NET-COS-0007 · superseded-by: —

**Rule.** Cosmos contract addresses differ between chains, contracts are instantiated without an admin, and duplicate chain ids are refused.
**Why.** Chain ids are not globally unique (`testing`, `localwasm`, restarted testnets, forks that keep the id) and a classic wasmd address is a function of code id and instance id, so a `pay` signed on one chain ran on its twin; immutability without an admin follows CTR-GEN-0002.
**Cost if wrong.** A signed payment replays on a twin chain.
**Source.** [history/specs/2026-10-03-net-cosmos.md](../history/specs/2026-10-03-net-cosmos.md) line 238.
