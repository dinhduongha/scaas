### CTR-TOK-0015 — Open factory: anyone creates tokens
- old: UD:§20 · status: current · owner: yes · date: 2026-08-30 · normative: contracts/token-wrappers.md#CTR-TOK-0015 · superseded-by: —

**Why.** An open factory means anyone can create tokens or wrap any token; SCaaS is not a gatekeeper.
**Cost if wrong.** Spam tokens exist; provenance getters (CTR-TOK-0017) let clients filter them.
**Source.** `research/_USER-DECISIONS.md:1079`

Change (2026-10-20): owner 2026-10-19 (plan 5g-Z1, CTR-ZTH-0020) — the factory stays open for token creation; what the
creator no longer chooses is a confidential token's verifier: it is fixed by the implementation release (constructor
immutables, registered only on the factory's canonical set), and the creator picks it only by picking the version. Status: built, commit `690a295a` (plan Task 5g-Z1).

Change (2026-10-20): owner 2026-10-20 (plan 5g-Z2) — the confidential release's verifiers are the `deps` of the env
version the registrar names at `deployTokenImplementation` (CTR-TOK-0003 Change of 2026-10-20), immutables of its code by
construction; the creator still picks them only by picking the version. Status: built on branch `rev2-zether-z2`, commit `0f88e66f` (plan Task 5g-Z2).
