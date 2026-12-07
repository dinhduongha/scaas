### NODE-ADM-0009 — LAST_ADMIN counts built-in users only
- old: NI:I8(last-admin) · status: open · owner: no · date: 2026-10-07 · normative: node/admin-auth.md#NODE-ADM-0009 · superseded-by: —

**Why.** OIDC callers are not node users; counting them would let an IdP change lock the node out.
**Cost if wrong.** Default applied; an owner may revisit.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 1619.
