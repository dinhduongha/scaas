### NODE-MESH-0017 — payee_fee jobs use restricted bus scope
- old: R193(node) · status: current · owner: no · date: 2026-10-06 · normative: node/mesh.md#NODE-MESH-0017 · superseded-by: —

**Why.** A payee-fee co-signature must not travel to open peers.
**Source.** [history/specs/2026-10-06-tender-sponsorship-shredding.md](../history/specs/2026-10-06-tender-sponsorship-shredding.md) line 181.

Change (owner 2026-11-12, [CTR-MTX-0086](../contracts/metatx.md#CTR-MTX-0086); status: BUILT on branch `ua-mtx-fix2-contracts`, UNAUDITED): the job field is `payee_fee` (was `receiver_fee`, refused by name `RECEIVER_FEE_REFUSED`); the rule is unchanged.
Change (2026-11-12, Fable check of the `ua-mtx-fix2-contracts` fixes, N-4, under the rule "one rule on every chain"; status: BUILT on branch `ua-mtx-fix2-contracts`, UNAUDITED): a job carrying `payee_fee` is refused by name (`PAYEE_FEE_REFUSED`, was free text) and `receiver_fee` `RECEIVER_FEE_REFUSED` on every family, before any build: the EVM lanes in `work_from_job`, the other adapters in `step_once` (they ignored both fields and would have relayed the job without the payee's authorization); the payee fee is an EVM entry only, the other families have none. Tests `adapter::tests::payee_fee_fields_are_refused_on_every_family`, `outbox_jobs_are_normalized_and_keyed_by_the_token_digest`.
