### NET-SOR-0013 — Reject crossOrigin true and topOrigin
- old: R8-13 · status: current · owner: no · date: 2026-10-07 · normative: networks/soroban.md#NET-SOR-0013 · superseded-by: —

**Rule.** The Soroban passkey verifier refuses `"crossOrigin":true` and any `topOrigin`
**Why.** The verifier checked only `type`, `challenge` and `origin`, so a relying-party page embedded in a cross-origin iframe (Permissions-Policy `publickey-credentials-get`) yields a valid assertion under an attacker's page.
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 238.
