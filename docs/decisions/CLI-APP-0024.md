### CLI-APP-0024 — Keys run in a dedicated worker
- old: R175 · status: current · owner: no · date: 2026-10-06 · normative: clients/scaas-sdk.md#CLI-APP-0024 · superseded-by: —

**Why.** A compromised transitive dependency in any SDK chunk could otherwise read an unlocked seed.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 129.

**Change 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). The rule moved with its text from the app's document to [scaas-sdk.md](../clients/scaas-sdk.md#CLI-APP-0024) and stays current: it binds every browser client that holds keys through clientkeys or the SDK's wasm build. scaas-app keeps the secret in the worker that holds the SDK (scaas-app's plan `docs/plans/2026-11-27-scaas-app-tauri.md`, task WT3). The text as it stood: [history](../history/specs/2026-12-30-app-console-and-dapp.md).
