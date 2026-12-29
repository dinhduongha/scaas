### NET-SOL-0002 — Solana Rejected table; scaas errors Reverted
- old: RS12-16(table) · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0002 · superseded-by: —

**Rule.** Solana outcome classes: preflight refusals free the lane; a `scaas` error is `Reverted`; the adapter rebroadcasts.
**Why.** A preflight refusal never lands and resending never passes, so the lane is freed at once; RPC nodes often drop transactions under congestion, so the adapter resends the same bytes while the nonce has not moved.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 24.
