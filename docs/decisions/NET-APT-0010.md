### NET-APT-0010 — Finality commit; REST scan by package
- old: RS11-9 · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0010 · superseded-by: —

**Rule.** Aptos finality is commit (AptosBFT), indexed by block height; a block with missing transactions fails the range.
**Why.** AptosBFT commits are final and the REST API returns only committed state; a block returned with fewer transactions than its version range is incomplete, and closing that range would skip events.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 662.
