### CLI-APP-0023 — approve only on outside tokens, spender allowlist
- old: R174 · status: withdrawn · owner: no · date: 2026-10-08 · normative: — · superseded-by: —

Change: the app never offers `approve` on a SCaaS token; spenders on outside tokens are a listed DEX or a cross-checked wrapper. Source add: §2 A5, A6, §3 MG-7.

**Withdrawn 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). Where it is held now: scaas-app's wrap and DEX entries are the SDK's calls with their review (scaas-app's plan `docs/plans/2026-11-27-scaas-app-tauri.md`, the overlap table, screens 8, 12 and 13). No EOA approve of a SCaaS token stands: [CLI-SGN-0036](CLI-SGN-0036.md). The text as it stood: [history](../history/specs/2026-12-30-app-console-and-dapp.md). The id is not reused.
