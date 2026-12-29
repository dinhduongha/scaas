### NET-ALG-0001 — Algorand: the full SCaaS feature set from the start; scope
- old: — · status: current · owner: yes · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0001 · superseded-by: —

**Rule.** Algorand is a full SCaaS family: token with `mtx_pay`, the relayed pay, `mtx_pay_meta` (CTR-MTX-0026);
mandate; DEX; smart-key / passkey UA accounts; the relay-fee router (CTR-MTX-0027) from the start; the `scaas-node`
adapter; `clientkeys`, `ua-rs`, `ua-qt` signing; an Algorand localnet run through `scripts/capped` and docker with
`--memory`; tests and shared vectors; `docs/networks/algorand.md` (owner 2026-10-28, spec §0 row 1). Out of scope
(controller call accepted by the owner): Zether and PQZ, PQ signers, the asset suite, token wrappers, the tender, the
mesh (job API only), NET-ALL-0026 `MetaCall` / `MetaTransfer`, public testnets and mainnet, receiver-pays. Status:
BUILT, near-algorand Tasks 11–21 (first commit `b9e758d8`, last code commit `98ada747`).
**Why.** Algorand keeps balances for good at a one-time MBR (research note §1, §8); the owner wants the metatx-split
semantics from day one.
**Cost if wrong.** Missing parts later mean a redeploy (all chains are test-only).
**Source.** spec [2026-10-28-near-algorand-design.md](../superpowers/specs/2026-10-28-near-algorand-design.md) §0, §1; [research/near-algorand.md](../research/near-algorand.md).
