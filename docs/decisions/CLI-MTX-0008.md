### CLI-MTX-0008 — `scaas-matrix` push: no pusher by default, `event_id_only`, none for a hidden profile
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0008 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0008).) A pusher only on the caller's call, format `event_id_only`, refused for a hidden profile (`MatrixPushHidden`); a `net.scaas.pqchat.v1` push rule only on opt-in.
**Status.** BUILT on branch `scaas-matrix` (unit, profile and Synapse e2e tests; mutants in `clients/scaas-matrix/runs/`). UNAUDITED.
**Why.** CLI-PQC-0019 G3.
**Cost if wrong.** Message text or a hidden profile revealed to a push service.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §7.

Change (controller 2026-11-27, Fable's review of `c414f6eaa` applied; owner: no, owner may override; status: BUILT on branch `scaas-matrix`, UNAUDITED): a pusher's URL is `https`; removing a pusher or the PqChat rule is allowed in a hidden profile (D-7, E-11).
