### CLI-MTX-0012 — `scaas-matrix`'s errors are named and carry nothing secret
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0012 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0012).) Twelve names, the app-core contract's six Matrix and endpoint names among them; `Display` is the name; no token, key, password, text, room id or Matrix id in an error.
**Status.** BUILT on branch `scaas-matrix` (unit, profile and Synapse e2e tests; mutants in `clients/scaas-matrix/runs/`). UNAUDITED.
**Why.** Contract §7 and §11.3.
**Cost if wrong.** A secret or an identifier in a log line.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §9.

Change (controller 2026-11-27, Fable's review of `c414f6eaa` applied; owner: no, owner may override; status: BUILT on branch `scaas-matrix`, UNAUDITED): `Argument` renamed `MatrixArgument` (scaas-app's §7 has an `Argument` of another meaning), `MatrixDeviceUnverified` added; a homeserver failure of a recovery or backup call is `MatrixSend`, `MatrixStore` stays for local stores (A-14, D-15).
