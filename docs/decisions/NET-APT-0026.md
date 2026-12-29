### NET-APT-0026 — Mesh verifies Aptos signatures locally
- old: RS11-26 · status: current · owner: no · date: 2026-10-07 · normative: networks/aptos.md#NET-APT-0026 · superseded-by: —

**Rule.** Mesh and gateway verify Aptos signatures locally before any simulation
**Why.** The mesh decoders checked only domain, network and contract, so every peer paid a simulation or view call for each garbage intent.
**Cost if wrong.** One cached state read per new subject.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 706.; [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 149
