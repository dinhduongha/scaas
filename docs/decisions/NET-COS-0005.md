### NET-COS-0005 — Cosmos DEX fill-or-kill, batch all-or-nothing
- old: R9-2 · status: current · owner: no · date: 2026-10-03 · normative: networks/cosmos.md#NET-COS-0005 · superseded-by: —

**Rule.** Cosmos DEX orders are fill-or-kill, and a multi-pair batch is atomic as a whole.
**Why.** Each leg is a fixed signed transfer, so a partial fill cannot be expressed on chain; several `MsgExecuteContract` messages in one Cosmos transaction revert together, so per-pair atomicity does not exist and the off-chain book sends single pairs when a failure must be isolated.
**Source.** [history/specs/2026-10-03-net-cosmos.md](../history/specs/2026-10-03-net-cosmos.md) line 117.
