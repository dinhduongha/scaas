### CLI-RPC-0001 — One network crate; no keys, no signing, no lane sends
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/scaas-rpc.md#CLI-RPC-0001 · superseded-by: —

**Rule.** (Summary; normative [scaas-rpc.md](../clients/scaas-rpc.md#CLI-RPC-0001).) `scaas-rpc` holds the endpoint list and its rules, a reader per chain family (EVM through alloy first) and the scaas-node client; the node's adapters, `scaas-pqz-verifier` and `scaas-sdk` read through it. No subject or lane key, no signer; the node's lane sends and its `dead` decisions stay in the node; an endpoint's credential goes to that endpoint only.
**Status.** BUILT on branch `scaas-sdk` (plan `2026-11-17-scaas-rpc` T1, T5, T8, T14–T22). UNAUDITED.
**Why.** Owner 2026-11-11 (TODO 8b): the shared network crate, so node, SDK and verifier share one rule; lane-key sending stays in the node. Owner 2026-11-17: the spec now, `scaas-rpc` before `scaas-sdk`.
**Cost if wrong.** Three copies of the endpoint rule drift apart (the node's EVM reads fail over today, its other families read one endpoint, the verifier fails over without the node's head and identity checks).
**Source.** TODO 8b; owner 2026-11-17: as proposed, write it now; owner 2026-11-16: build the SDK and the wallet before the freeze; [spec](../superpowers/specs/2026-11-17-scaas-rpc.md) §1, §2.
