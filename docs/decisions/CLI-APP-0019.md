### CLI-APP-0019 — App dials only allowlisted origins
- old: R170 · status: current · owner: no · date: 2026-10-06 · normative: clients/app.md#CLI-APP-0019 · superseded-by: —

**Why.** Network-learned URLs are attacker-chosen, and SDKs issue their own requests.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 124.

**Change 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). The allowlist is the admin URLs and the OIDC origins; no chain RPC or gateway is dialed.
