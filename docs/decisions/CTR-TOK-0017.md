### CTR-TOK-0017 — Provenance getters instead of gatekeeping
- old: UD:§20.4 · status: current · owner: yes · date: 2026-08-30 · normative: contracts/token-wrappers.md#CTR-TOK-0017 · superseded-by: —

**Why.** Every token answers immutably who created it and from which implementation; clients decide trust instead of the factory.
**Cost if wrong.** Clients that ignore provenance can be shown look-alike tokens.
**Source.** `research/_USER-DECISIONS.md:1255`

Change (2026-10-20): owner 2026-10-19 (plan 5g-Z1) — provenance gains `isRegisteredToken(token)` (made from a registered
version, `version ≠ 0`); a version-0 token is unvetted code and clients and the gateway treat it so. For confidential
tokens the factory is the published source of the canonical verifiers (CTR-ZTH-0020) instead of a client-side list. Status: built, commit `690a295a` (plan Task 5g-Z1).

Change (2026-10-20): owner 2026-10-20 (plan 5g-Z2) — the factory publishes a confidential token's verifiers through its
release: `releaseOf(kind, version)` gives `envVersion` and `envHash`, `envOf(kind, envVersion).deps` the addresses (5g-Z1's
`zetherVerifiers` / `pqzVerifier` views are removed with `Canonical`). Status: built on branch `rev2-zether-z2`, commit `0f88e66f` (plan Task 5g-Z2).
