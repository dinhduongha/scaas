### CLI-MTX-0004 — The Matrix session is kept in the encrypted store; the homeserver URL is `https`
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0004 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0004).) One session record (homeserver, user, device, access token) in the encrypted state store, read back by `restore`; no refresh token in this version; `logout` invalidates the token and deletes the stores; the password never stored; `http` only for a loopback IP literal.
**Status.** BUILT on branch `scaas-matrix` (unit, profile and Synapse e2e tests; mutants in `clients/scaas-matrix/runs/`). UNAUDITED.
**Why.** Contract §11.3; nothing of a hidden profile in the clear; the local test homeserver runs on loopback.
**Cost if wrong.** A token or homeserver name readable on disk, or a login over plain HTTP.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §4.

Change (controller 2026-11-27, Fable's review of `c414f6eaa` applied; owner: no, owner may override; status: BUILT on branch `scaas-matrix`, UNAUDITED): matrix-sdk-sqlite keeps a custom value as given, so the session, settings and marks records are sealed by the crate's record cipher (matrix-sdk-store-encryption's `StoreCipher`, exported under the store key, the record's name inside) before they are stored (F-1, P1); a login on a directory that holds a store is refused (`MatrixSession`), a failure after the server's acceptance logs that device out and deletes what was written; the login's well-known is not followed, a discovered homeserver is `https`; `logout` bounds the server call to 30 s, always deletes the stores, answers whether the server invalidated the token (A-5, D-8, E-4, A-10).
