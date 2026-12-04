# Specs

Dated design specs. A spec is the design record of one round; the rules it settles live in `docs/decisions.md` and the
component docs, which win over a spec (AGENTS.md "Which source wins").

## Anonymity pools: the eight layers

Each pool has one umbrella spec (layers, build order, the diagram) and one file per layer. Every layer file opens with
its interface to the layer below and what it offers the layer above. **Zether ≠ PQZ:** two pools, two sets of files.

| Layer | PQZ pool | Zether pool |
|---|---|---|
| Umbrella: layers, build order | [pqz-anonymity](2026-11-30-pqz-anonymity.md) | [zether-anonymity](2026-11-30-zether-anonymity.md) |
| L0 core mathematics | [-core](2026-11-30-pqz-anonymity-core.md) | [-core](2026-11-30-zether-anonymity-core.md) |
| L1 verification | [-verify](2026-11-30-pqz-anonymity-verify.md) (the precompile, `pqz-core/nethermind`); `OFFCHAIN`: [pqz-verifier-service](2026-11-30-pqz-verifier-service.md) | no file: EIP-2537 and `0x0f` on the chain; the Solidity verifiers and key libraries are L2's |
| L2 contract | [-contract](2026-11-30-pqz-anonymity-contract.md) (PQP) | [-contract](2026-11-30-zether-anonymity-contract.md) (ZAP) |
| L3 `ua-rs` and the other signers | [-ua-rs](2026-11-30-pqz-anonymity-ua-rs.md) | [-ua-rs](2026-11-30-zether-anonymity-ua-rs.md) |
| L4 SDK | [-sdk](2026-11-30-pqz-anonymity-sdk.md) | [-sdk](2026-11-30-zether-anonymity-sdk.md) |
| L5 app cores | [-app](2026-11-30-pqz-anonymity-app.md) | [-app](2026-11-30-zether-anonymity-app.md) |
| L6 CLI and bindings | [-cli-bindings](2026-11-30-pqz-anonymity-cli-bindings.md) | [-cli-bindings](2026-11-30-zether-anonymity-cli-bindings.md) |
| L7 clients | [-clients](2026-11-30-pqz-anonymity-clients.md) | [-clients](2026-11-30-zether-anonymity-clients.md) |
| The node | a side service, its own round ([ARCH-POS-35](../../decisions.md#ARCH-POS-35)) | the same |

**Build order** (each umbrella spec states it): a layer is built once the layer below is merged and reviewed clean.
PQZ: L0, L1 (its exit gate the price calibration, PQP-53), L2, then upward. Zether: L0, then L2 with its
verifying-key libraries, then upward.

**Public wraps** ([public-wraps](2026-12-04-public-wraps.md), PWR-1 to PWR-19) edit both `-contract` files and wait for
the pool release (PWR-11).
