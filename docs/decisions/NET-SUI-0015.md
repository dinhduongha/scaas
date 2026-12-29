### NET-SUI-0015 — Sui package immutable at deploy
- old: RS7-14 · status: current · owner: yes · date: 2026-10-07 · normative: networks/sui.md#NET-SUI-0015 · superseded-by: —

**Rule.** The Sui package is immutable from deploy.
**Why.** Owner decision (2026-10-07), the Sui case of immutable contracts (CTR-GEN-0002): a fix ships as a new package, and holders move funds by signing a `pay` from the old account, whose code keeps running.
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 306.
