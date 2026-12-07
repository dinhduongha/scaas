### NET-SOL-0010 — Domain = genesis hash, node cross-check
- old: RS12-8 · status: current · owner: no · date: 2026-10-07 · normative: networks/solana.md#NET-SOL-0010 · superseded-by: —

**Rule.** The Solana domain is the genesis hash held by `Config` and cross-checked by the node, plus the PDA, the op and the asset.
**Why.** A program cannot read the genesis hash on chain (there is no sysvar for it), so it is stored at `initialize` and the adapter checks it at start; the same program keypair deployed on two clusters still gets two domains.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 707.
