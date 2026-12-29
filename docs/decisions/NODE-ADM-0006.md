### NODE-ADM-0006 — API keys and admin credentials never cross
- old: R109 · status: current · owner: no · date: 2026-10-06 · normative: node/admin-auth.md#NODE-ADM-0006 · superseded-by: —

**Why.** A leaked client key must never reach configuration, and admin credentials must never be scripted into clients.
**Cost if wrong.** Mixing them turns a client compromise into a node compromise.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 134.
