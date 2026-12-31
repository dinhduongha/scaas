### CLI-APP-0003 — App has no server and no secrets
- old: R152 · status: current · owner: no · date: 2026-10-06 · normative: clients/app.md#CLI-APP-0003 · superseded-by: —

**Why.** Machine credentials and admin credentials never cross (NODE-ADM-0006).
**Cost if wrong.** public gateways run with auth `none` behind a host proxy with rate limits.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 106.

**Change 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). The app talks to the admin API and the configured OIDC issuers only; the chain RPCs and the gateway were the dApp's peers.
