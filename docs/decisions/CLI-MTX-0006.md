### CLI-MTX-0006 — Matrix rooms and PqChat rooms apart in `scaas-matrix`
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0006 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0006).) A room the transport created, joined or holds an invite to is marked PqChat in the encrypted store; the Matrix list never shows it; Matrix actions in it are refused (`MatrixRoomKind`); a PqChat event in a Matrix room is "needs the SCaaS build".
**Status.** BUILT on branch `scaas-matrix` (unit, profile and Synapse e2e tests; mutants in `clients/scaas-matrix/runs/`). UNAUDITED.
**Why.** CLI-PQC-0019 G1; CLI-PQC-0005.
**Cost if wrong.** A PqChat room shown or used as an ordinary room.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §6.

Change (controller 2026-11-27, Fable's review of `c414f6eaa` applied; owner: no, owner may override; status: BUILT on branch `scaas-matrix`, UNAUDITED): a mark is a room id of at most 255 bytes; an invite is never held for a room the account is joined to as a Matrix room (`MatrixRoomKind`); the trait's `hold_invite` returns a result and `pqchat-core`'s `preview` fails closed on a refusal; the new trait call `bound(room)`, made by `pqchat-core`'s `join_room` on every bound answer, and every write or read the transport makes in a room mark it, so a fresh device, a new login or a profile without a store key learns the bindings; the marks are written only when changed, one write at a time; leaving or declining is allowed in either kind; the scaas build previews pending sessions before it lists Matrix invites (A-1, B-1, D-1, D-2, D-3, D-5, E-1, E-2).

Change (controller 2026-11-27, Fable's re-check of `307474279` applied; owner: no, owner may override; status: BUILT on branch `scaas-matrix`, UNAUDITED): the held invites are a set of their own (at most 256, the oldest dropped, released by `hold_invite(room, false)`), apart from the user's own rooms (at most 4,096); a hold asks the homeserver whether the room is joined and fails closed without an answer; a marked id is printable ASCII; `pqchat-core`'s `tell_bound_rooms` names every bound room to a new login (R-1, R-2, R-3, R-5).

Change (controller 2026-11-27, Fable's re-check of R-1 at `961fb6eee` applied; owner: no, owner may override; status: BUILT on branch `scaas-matrix`, UNAUDITED): a held room the account joins from another client is a Matrix room again (released at the next sync, and a new hold of it refused); `pqchat-core`'s `preview` holds only a room the account is not joined to (J-1, J-2).
