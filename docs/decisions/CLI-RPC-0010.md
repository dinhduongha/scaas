### CLI-RPC-0010 — The scaas-node client sends named fields and reads the node's error contract by code
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-rpc.md#CLI-RPC-0010 · superseded-by: —

**Rule.** (Summary; normative [scaas-rpc.md](../clients/scaas-rpc.md#CLI-RPC-0010).) The gateway routes the node serves, bodies as `ua-rs` builds them, a body cap before sending, errors by `code`, `api` 1, auth `none` / `bearer` / `hmac` per endpoint; a job API client comes with its first route, server-side only.
**Status.** BUILT for the routes the node serves (plan T10, T11, T13 S14); the job API client PLANNED. UNAUDITED.
**Why.** Explicit parameters end to end; one client the SDK, the CLI and services share; job API keys never in an end-user app (NODE-ADM-0006); Fable F8: a credential per endpoint.
**Cost if wrong.** A client that packs or rewrites an operation sends bytes the subject did not sign, or keys a decision on an error's free text.
**Source.** Fable review 2026-11-17 F8, F27; [spec](../superpowers/specs/2026-11-17-scaas-rpc.md) §6.
