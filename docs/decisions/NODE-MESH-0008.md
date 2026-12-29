### NODE-MESH-0008 — intent_id is the contract digest
- old: R78 · status: current · owner: yes · date: 2026-10-05 · normative: node/mesh.md#NODE-MESH-0008 · superseded-by: —

**Why.** Using the contract's digest as id lets every node dedupe and match events without a separate registry.
**Source.** [history/specs/2026-10-05-relayer-mesh-design.md](../history/specs/2026-10-05-relayer-mesh-design.md) line 78.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R45; status: BUILT on branch `ua-mtx-merge`, UNAUDITED: `scaas-node/src/mesh/digest.rs`, `tests/mesh_vectors.rs`): the intent id of an EVM or Hedera token body is the UA digest of its `UAMetaTransfer` / `UAMetaTransaction`.
