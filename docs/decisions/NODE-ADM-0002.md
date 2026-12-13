### NODE-ADM-0002 — Admin auth: built-in users plus optional OIDC
- old: R106 · status: current · owner: yes · date: 2026-10-06 · normative: node/admin-auth.md#NODE-ADM-0002 · superseded-by: —

**Why.** Small deployments need no IdP; organisations with one get SSO. Two modes, one role model.
**Cost if wrong.** A deployment without OIDC relies on node passwords; Argon2id and lockout bound guessing.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 130; [history/specs/2026-10-06-mesh-gossip-amendment.md](../history/specs/2026-10-06-mesh-gossip-amendment.md) line 1021.
