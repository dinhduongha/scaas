### NODE-DEX-0018 — The node keeps no surplus: income is the relayer share of the signed fee
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: node/dex-venue.md#NODE-DEX-0018 · superseded-by: —

**Why.** Owner: the surplus is the signer's and the node's income is only the relayer share. The contract pays all output that reaches the DEX to the signers; what it cannot see is output routed elsewhere, so the node never sets a swap recipient outside the DEX and publishes quote and result per plan (`/v1/dex/exchanges/{ref}`).
**Cost if wrong.** A node that keeps part of the route output turns its quote into a hidden fee on top of the signed one.
**Source.** `history/specs/2026-10-08-dex-exchange-design.md` §2 S4, S6, §3 DS-7.
