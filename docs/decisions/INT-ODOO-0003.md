### INT-ODOO-0003 — First key registered with HMAC challenge
- old: RS4-12 · status: current · owner: no · date: 2026-10-03 · normative: integration-odoo-example.md#INT-ODOO-0003 · superseded-by: —

**Rule.** The first key registers in two steps with an HMAC challenge.
**Why.** A new key must prove possession and its origin before it is stored, which blocks a broken first key at registration; the HMAC challenge needs no server state, and the proof message is domain-separated so a server-chosen challenge is never the digest of a real operation.
**Source.** [history/plans/2026-10-03-r3-passkey-seed.md](../history/plans/2026-10-03-r3-passkey-seed.md) line 51.
