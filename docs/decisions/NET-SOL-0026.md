### NET-SOL-0026 — Mesh verifies Solana signatures locally
- old: RS12-25 · status: current · owner: no · date: 2026-10-07 · normative: networks/solana.md#NET-SOL-0026 · superseded-by: —

**Rule.** Mesh and gateway verify Solana signatures locally before any simulation
**Why.** The mesh decoders checked only domain, network and contract, so every peer paid a simulation for each garbage intent.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 746.; [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 149
