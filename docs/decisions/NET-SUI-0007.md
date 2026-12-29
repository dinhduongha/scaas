### NET-SUI-0007 — Relayer builds PTB BCS locally
- old: RS7-5 · status: current · owner: no · date: 2026-10-03 · normative: networks/sui.md#NET-SUI-0007 · superseded-by: —

**Rule.** The relayer builds the PTB BCS locally and resends the same bytes.
**Why.** Signing bytes built by the RPC (`unsafe_moveCall`) is blind signing that lets the RPC take the lane's gas coin; resending the same bytes never puts a second signed transaction on the same gas coin version.
**Cost if wrong.** A second transaction on the same gas coin version equivocates and locks the coin until the epoch ends.
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 276.
