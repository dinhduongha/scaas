### NET-SOL-0001 — Solana network = build-time genesis hash
- old: CR-R3-4 · status: current · owner: no · date: 2026-10-07 · normative: networks/solana.md#NET-SOL-0001 · superseded-by: —

**Why.** Today `initialize(network, admin)` stores any 32 bytes (`account.rs:28-34`), so a Config initialised with another cluster's hash makes that cluster's signatures valid here for the same PDA, for any relayer; our node is protected by the cross-check, third-party relayers are not.
**Cost if wrong.** one build per cluster (already one per program id). SPECIFIED. **Operator invariant until it lands:** never reuse a Solana program id across clusters, and keep the node's genesis cross-check on. Chains are keyed `solana:<genesis hash>`.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 663.
