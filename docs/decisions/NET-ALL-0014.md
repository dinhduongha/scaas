### NET-ALL-0014 — ERP verifies only keys it can prove
- old: net-aptos:L9, net-solana:L9 · status: current · owner: no · date: 2026-10-04 · normative: networks/README.md#NET-ALL-0014 · superseded-by: —

**Rule.** A client verifies a signature only with a key it can prove belongs to the payer
**Why.** The GRAM and Sui reviews found signatures accepted from keys not tied to the payer. A key added later on chain cannot be checked by the ERP without an RPC call, so it answers "unknown" and the node's simulation decides; it never answers "valid" for a key it cannot prove.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 45; [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 49.
