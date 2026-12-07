### CLI-RPC-0011 — No URL, credential or request body in a log line or an error
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-rpc.md#CLI-RPC-0011 · superseded-by: —

**Rule.** (Summary; normative [scaas-rpc.md](../clients/scaas-rpc.md#CLI-RPC-0011).) Endpoints named by index and label; every `scheme://…` token redacted; an endpoint's text cut to 256 bytes, control characters removed; no signed bytes, ciphertext, proof, credential or header in a log.
**Status.** BUILT in the crate (plan T1, T2, T13 S4, S5); the node's redaction is BUILT (NODE-GW-0006). UNAUDITED.
**Why.** An RPC URL often carries a provider key; the node's own redaction (Fable E N-8, R-7) moves with its reads. Fable F21 (2026-11-17): redaction knows only `scheme://`, so an echoed key without one needs the cap.
**Cost if wrong.** A provider key or an internal host leaks through a job error or an app's log.
**Source.** NODE-GW-0006; Fable review 2026-11-17 F21; [spec](../superpowers/specs/2026-11-17-scaas-rpc.md) §9.
