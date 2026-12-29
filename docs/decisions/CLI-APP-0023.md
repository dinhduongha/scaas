### CLI-APP-0023 — approve only on outside tokens, spender allowlist
- old: R174 · status: current · owner: no · date: 2026-10-08 · normative: clients/app.md#CLI-APP-0023 · superseded-by: —

Change: the app never offers `approve` on a SCaaS token; spenders on outside tokens are a listed DEX or a cross-checked wrapper. Source add: §2 A5, A6, §3 MG-7.
