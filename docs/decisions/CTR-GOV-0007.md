### CTR-GOV-0007 — set_admin and renounce_admin outside the EVM
- old: governance:D7 · status: current · owner: yes · date: 2026-11-02 · normative: decisions/CTR-GOV-0007.md#CTR-GOV-0007 · superseded-by: —

**Rule.** `set_admin` (two-step) and `renounce_admin` on the Soroban token and DEX before their freeze. NEAR takes the same two entries in its UA round. Algorand takes the same two entries in its UA round. Sui's `AdminCap` gets `store` or a two-step transfer before `make_immutable`.
**Status.** Decided as recommended, not built: Part D7 of the governance plan, on its own branch after `ua8-soroban` merges; the other families in their own rounds. SPECIFIED (governance spec §6.3).
**Why.** Without it every Soroban token is write-once forever, and a fixed supply there is "initial mint, then renounce", which needs the entry.
**Cost if wrong.** Small per family; a family frozen first cannot add it later without a new deployment.
**Change (owner 2026-11-02).** TON, Solana, Cosmos and Aptos take the same entries in their rounds. Semantics, every family: a two-step with acceptance; a renounce clears the pending; the admin is an option; a renounce is one-way. Sui takes the two-step and a burn, not `store`. Attack B-23, B-24.
**Source.** `research/governance/permission-model.md` §4, §6.
