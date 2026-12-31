### CLI-APP-0013 — Zether runs in a session worker
- old: R164 · status: withdrawn · owner: no · date: 2026-10-06 · normative: — · superseded-by: —

**Rule.** Zether runs in one session worker.
**Why.** The worker opens the confidential vault itself, so the Zether secret key never enters the main page realm.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 118.

**Withdrawn 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). Where it is held now: scaas-app runs every proof, key derivation and scan in a dedicated worker that holds the SDK (scaas-app's plan `docs/plans/2026-11-27-scaas-app-tauri.md`, task WT3); the reading rules are [CLI-SDK-0010](CLI-SDK-0010.md). The text as it stood: [history](../history/specs/2026-12-30-app-console-and-dapp.md). The id is not reused.
