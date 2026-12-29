### NODE-GSP-0007 — Gossip validation pipeline and Reject rule
- old: R118, UD:§22.3 · status: current · owner: yes · date: 2026-10-06 · normative: node/gossip.md#NODE-GSP-0007 · superseded-by: —

**Why.** Rejects cost the sender score; only faults decidable from the bytes may reject, so honest peers are never punished. Checking the meta nonce with `eth_call` at receipt is exact but does not run at gossip speed: a node receiving 500 intents a second would make 500 RPC calls a second just to filter garbage. The freshness check is therefore one batched read, off the event loop and failing open for forwarding.
**Cost if wrong.** Over-rejecting eclipses a node by itself.
**Source.** [history/specs/2026-10-06-mesh-gossip-amendment.md](../history/specs/2026-10-06-mesh-gossip-amendment.md) line 79; [research/_USER-DECISIONS.md](../research/_USER-DECISIONS.md) line 1767.
