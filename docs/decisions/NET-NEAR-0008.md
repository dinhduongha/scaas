### NET-NEAR-0008 — NEAR: the full SCaaS feature set from the start; scope
- old: — · status: current · owner: yes · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0008 · superseded-by: —

**Rule.** NEAR is a full SCaaS family: token with `mtx_pay`, the relayed pay, `mtx_pay_meta` (CTR-MTX-0026); mandate;
DEX; smart-key / passkey UA accounts; the relay-fee router (CTR-MTX-0027) from the start; the `scaas-node` adapter;
`clientkeys`, `ua-rs`, `ua-qt` signing; a near-sandbox devnet run through `scripts/capped`; tests and shared vectors;
`docs/networks/near.md` (owner 2026-10-28, spec §0 row 1). Out of scope (spec §0 / §1, controller call accepted by the
owner): Zether and PQZ (EVM precompile families only, as on Soroban / Aptos), PQ signers, the asset suite, token
wrappers, the tender, the mesh (job API only), NET-ALL-0026 `MetaCall` / `MetaTransfer` (NEAR signs the built `MetaOp`
v1), public testnets and mainnet, receiver-pays. The spec is kept short: decisions and rule tables, ids cited, no code
(owner). Status: BUILT, near-algorand Tasks 1–21 (first commit `a2a64668`, last code commit `870caf05`).
**Why.** NEAR keeps balances for good at a one-time storage deposit (research note §1, §8); the owner wants the
metatx-split semantics from day one, not a later migration.
**Cost if wrong.** A narrower family would need the missing parts later on a deployed contract set: a redeploy (all
chains are test-only today).
**Source.** spec [2026-10-28-near-algorand-design.md](../superpowers/specs/2026-10-28-near-algorand-design.md) §0, §1; [research/near-algorand.md](../research/near-algorand.md).
