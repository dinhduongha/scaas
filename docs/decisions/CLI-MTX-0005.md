### CLI-MTX-0005 — `scaas-matrix` defaults: private receipts, no typing, no presence; nothing ephemeral in a PqChat room
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0005 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0005).) `m.read.private` unless public receipts are turned on; no typing notice unless turned on; `set_presence=offline` on every sync; no `m.fully_read`; no invite answered by itself; none of these ever in a PqChat room.
**Status.** BUILT on branch `scaas-matrix` (unit, profile and Synapse e2e tests; mutants in `clients/scaas-matrix/runs/`). UNAUDITED.
**Why.** CLI-PQC-0019 G2, G4.
**Cost if wrong.** Timing metadata to the homeserver and every member by a default the user never chose.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §6.
