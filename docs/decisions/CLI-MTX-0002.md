### CLI-MTX-0002 — One `scaas-matrix` client per profile directory, under an OS file lock
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0002 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0002).) A second open of a profile's Matrix directory is refused (`MatrixProfileBusy`) while one is open; `close` stops sync, drops the stores and releases the lock; the switch order is the profile layer's.
**Status.** BUILT on branch `scaas-matrix` (unit, profile and Synapse e2e tests; mutants in `clients/scaas-matrix/runs/`). UNAUDITED.
**Why.** CLI-PQC-0020: one client per open profile; two clients on one store would corrupt it and mix sessions.
**Cost if wrong.** Two clients writing one profile's store, or a profile's Matrix reachable while another is open.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §4.

Change (controller 2026-11-27, Fable's review of `c414f6eaa` applied; owner: no, owner may override; status: BUILT on branch `scaas-matrix`, UNAUDITED): `close` also ends the update queue and takes the client from the transport's handle, which then fails and holds neither the client nor the lock; `wipe(dir)` deletes a directory's stores under the lock (A-2, A-6, D-4, E-3, F-3).

Change (controller 2026-11-28, user-profiles W1–W6 review D-1 = F-6 = H-3, D-2; owner: no, owner may override; status: BUILT on branch `user-profiles`, UNAUDITED): `close` releases the lock only once the store is closed: it waits for every call in flight (a read side of a gate each call holds; `close` takes the write side), for matrix-sdk's setup task (at most 5 s), closes the stores by `Client::pause`, drops the client and, where `/proc/self/fd` lists open files, waits until none under the store is open (at most 5 s); stores still open then keep the lock until the last handle goes. `restore` closes its probe store on every path. `logout` and a failed login's cleanup delete the stores after that close only, and a failed deletion is returned (`MatrixStore`) in place of being dropped.
