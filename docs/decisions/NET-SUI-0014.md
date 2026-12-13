### NET-SUI-0014 — Mesh checks sui_op signature first
- old: RS7-13 · status: current · owner: no · date: 2026-10-07 · normative: networks/sui.md#NET-SUI-0014 · superseded-by: —

**Rule.** The mesh checks a `sui_op` signature before any dry-run
**Why.** The mesh decoder did not check the `sui_op` signature at all, so any unsigned op reached a dry-run on every peer (NODE-MESH-0016).
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 304.
