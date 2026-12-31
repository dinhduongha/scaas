### CLI-APP-0010 — Static mode config.json and CSP
- old: R161 · status: current · owner: no · date: 2026-10-06 · normative: clients/app.md#CLI-APP-0010 · superseded-by: —

**Why.** One build, every host.
**Cost if wrong.** a host without headers runs the weaker meta CSP.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 115.

**Change 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). The config holds the nodes and their OIDC issuers only; a field of the dApp half is refused.
