### NODE-MESH-0016 — Verify signatures before any chain call
- old: R343 · status: current · owner: no · date: 2026-10-07 · normative: node/mesh.md#NODE-MESH-0016 · superseded-by: —

**Why.** Signature checks before chain calls stop forged intents from costing RPC.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 149.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R45; status: BUILT on branch `ua-mtx-merge`, UNAUDITED: `scaas-node/tests/mesh_vectors.rs`): the token KAT cases are the regenerated `UAMetaTransfer` rows (forge `TokenKat.t.sol`).
