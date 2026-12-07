### NODE-GW-0008 — A job submission's body cap fits the largest PQZ debit, on every chain
- old: — · status: current · owner: no · date: 2026-11-20 · normative: node/gateway.md#NODE-GW-0008 · superseded-by: —

**Rule.** `POST /v1/op` takes a body of at most 1,310,720 B (1.25 MiB) on every chain, in the node (`gateway::OP_BODY_MAX`, the
route's limit and the HMAC check's read) and in scaas-rpc (`node::OP_BODY_MAX`, refused before sending); every other gateway route
keeps 64 KiB. The decode stays bounded by the length and by serde_json's nesting limit for the depth.
**Why.** Every state-changing `mtx*` is relayable (AGENTS.md); a PQZ debit (proof and ciphertexts at most `MAX_INPUT`, 524,288 B,
as hex, with the signatures and named fields: under 1,088,000 B) was above the old 64 KiB cap, so self-relay only (P-T16-8). The
1 MiB "on the PQZ chain profile only" of the earlier text split a rule by chain kind and was never built; it is replaced.
**Status.** BUILT (branch `sdk-complete`): controller call (owner auto-run 2026-11-19: the controller picks the best simple option without asking).
**Source.** [node/gateway.md](../node/gateway.md#NODE-GW-0008); the SDK's plan T16 report, P-T16-8.

Under "Node — DEX venue":
