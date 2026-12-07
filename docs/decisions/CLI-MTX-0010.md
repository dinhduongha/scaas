### CLI-MTX-0010 — `scaas-matrix`'s `MatrixTransport` rides the profile's one client
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0010 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0010).) `transport()` over the same `matrix_sdk::Client`, one client-server request per call, no second sync loop, rooms created without `m.room.encryption`; `conformance` passes against Synapse.
**Status.** BUILT on branch `scaas-matrix` (unit, profile and Synapse e2e tests; mutants in `clients/scaas-matrix/runs/`). UNAUDITED.
**Why.** CLI-PQC-0020, CLI-PQC-0005: one login, one sync loop per profile.
**Cost if wrong.** A second login or sync loop, or an encrypted PqChat room a fresh device cannot read.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §8.

Change (controller 2026-11-27, Fable's review of `c414f6eaa` applied; owner: no, owner may override; status: BUILT on branch `scaas-matrix`, UNAUDITED): the transport fails once the client is closed; it implements `bound`; `create_room` fails closed when the server encrypted the new room; `members` leaves out departed members; `history` pages on while the token moves (B-3, D-17, D-19, A-17).
