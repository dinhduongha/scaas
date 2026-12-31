### CLI-APP-0004 — One adapter interface per family
- old: R153 · status: withdrawn · owner: yes · date: 2026-10-06 · normative: — · superseded-by: —

**Why.** Family SDKs are most of the bytes.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 107.

**Withdrawn 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). Where it is held now: scaas-app has no adapter of its own: the families are the SDK's (scaas-app's plan `docs/plans/2026-11-27-scaas-app-tauri.md`, the overlap table). `clientkeys`' family encoders `fam/*` stand in code under [CLI-SGN-0027](CLI-SGN-0027.md); whether an app signs through them is on the open list of [app.md](../clients/app.md#open). The text as it stood: [history](../history/specs/2026-12-30-app-console-and-dapp.md). The id is not reused.
