### NODE-MESH-0009 — Envelope spec scaas-intent/1.2
- old: R81 · status: current · owner: no · date: 2026-10-06 · normative: node/mesh.md#NODE-MESH-0009 · superseded-by: —

**Why.** A versioned, public envelope lets independent implementations interoperate.
**Source.** [history/specs/2026-10-05-relayer-mesh-design.md](../history/specs/2026-10-05-relayer-mesh-design.md) line 81.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R45; status: BUILT on branch `ua-mtx-merge`, UNAUDITED: `scaas-node/src/mesh/digest.rs`, `mesh/accept.rs`): the EVM and Hedera token body is the UA structs, `evm.ua_meta_tx` with its `auth` (`UASig`); the mandate wallets' body is the UA structs too; `SmartKeyAccount` keeps the address body; an address body naming a token is refused `OP_KIND_MISMATCH`.
