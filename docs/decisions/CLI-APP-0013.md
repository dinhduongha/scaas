### CLI-APP-0013 — Zether runs in a session worker
- old: R164 · status: current · owner: no · date: 2026-10-06 · normative: clients/app.md#CLI-APP-0013 · superseded-by: —

**Rule.** Zether runs in one session worker.
**Why.** The worker opens the confidential vault itself, so the Zether secret key never enters the main page realm.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 118.
