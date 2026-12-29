### NET-NEAR-0022 — NEAR: action fees read from the chain's protocol config
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/near.md#NET-NEAR-0022 · superseded-by: —

**Rule.** Ruling B (controller 2026-10-29): the node reads the action fees from `EXPERIMENTAL_protocol_config`
(`runtime_config.transaction_costs`) at start, prices max(send, exec) per item, refuses to start without them, re-reads
after 3,600 s; pinned constants stay only as test fixtures. Status: BUILT (`b7ed5556`, `8c58cf8a`). Supersedes
NET-NEAR-0082.
**Why.** Protocol 88's fees differed from the pinned nearcore defaults (function call 0.2 / 0.78 vs 2.32 Tgas); customer
chains may differ again (owner rule: no assumed chain figures).
**Cost if wrong.** A startup dependency on one RPC method, which every nearcore RPC serves.
**Source.** near-algorand Task 19 report (finding B, fix 1); `smartcontracts/near/runs/2026-10-28-near-e2e.txt`.
