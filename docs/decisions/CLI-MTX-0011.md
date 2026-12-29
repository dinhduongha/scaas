### CLI-MTX-0011 — `scaas-matrix` is native first; the web build later on IndexedDB
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0011 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0011).) SQLite (bundled) and a file lock natively; matrix-sdk with `js`, `indexeddb` on wasm32 later, the store opened with the profile's key; `pqchat-transport` builds for wasm32 now.
**Status.** PLANNED. UNAUDITED.
**Why.** CLI-PQC-0019 G5: chat in the web build later.
**Cost if wrong.** A web build without an encrypted store.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §11.
