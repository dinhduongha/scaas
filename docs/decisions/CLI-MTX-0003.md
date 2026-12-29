### CLI-MTX-0003 — The Matrix store key comes from the caller and stays in memory
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0003 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0003).) The profile's 32-byte sealed key is the raw key of every SQLite store; held zeroized until `close`; never on disk, in the OS secret storage, a log, an error or `Debug`; the crate makes no key; no key means memory stores.
**Status.** BUILT on branch `scaas-matrix` (unit, profile and Synapse e2e tests; mutants in `clients/scaas-matrix/runs/`). UNAUDITED.
**Why.** CLI-UPR-0029: the key is a sealed item of the profile.
**Cost if wrong.** A profile's chat readable without its passphrase.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §4.

Change (controller 2026-11-27, Fable's review of `c414f6eaa` applied; owner: no, owner may override; status: BUILT on branch `scaas-matrix`, UNAUDITED): the key reaches matrix-sdk's stores, where HKDF-SHA256 makes it the key that wraps each database's own store cipher (values encrypted, keys hashed, layout and sizes not hidden), and the crate's record cipher; `StoreKey::from_bytes` wipes the caller's copy (F-7, F-10).

Change (controller 2026-11-28, user-profiles W1–W6 review D-3; owner: no, owner may override; status: BUILT on branch `user-profiles`, UNAUDITED): `close` drops matrix-sdk's client (the stores' ciphers, the Olm account) and the crate's record cipher before it returns, matrix-sdk's setup task awaited first. What may outlive it is named: a setup task still waiting for the homeserver after 5 s keeps a client handle (Olm account, closed stores' ciphers) until its request ends, at most the 90 s request timeout; without `/proc/self/fd`, a database's last connection closes on a blocking thread just after `close`.
