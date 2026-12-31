### CLI-APP-0014 — Passkeys origin-bound; backup de-duplication
- old: R165 · status: current · owner: no · date: 2026-10-06 · normative: clients/scaas-sdk.md#CLI-APP-0014 · superseded-by: —

**Why.** The two deployment modes are two origins.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 119.

**Change 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). The rule moved, unchanged in what binds every client, to the SDK's document, where `SdkConfig.rp_id` stands in code. Its find-my-account flow is scaas-app's (scaas-app's plan `docs/plans/2026-11-27-scaas-app-tauri.md`, task T18).
