### NODE-ADM-0003 — OIDC JWT validation rules
- old: R106a(oidc) · status: current · owner: yes · date: 2026-10-06 · normative: node/admin-auth.md#NODE-ADM-0003 · superseded-by: —

**Why.** A strict, allowlisted validator closes the known JWT confusion attacks (alg, key, audience, ID-token-as-access).
**Cost if wrong.** A lax check is an admin takeover.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 131.
