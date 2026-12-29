### NODE-GW-0003 — Gateway call jobs only for UA registration
- old: R320 · status: current · owner: no · date: 2026-10-06 · normative: node/gateway.md#NODE-GW-0003 · superseded-by: —

**Why.** Only UA registration needs a call through the gateway; everything else is signed by subjects.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 137.

Change (2026-10-30, owner ruling R-node): the gateway's `call` jobs and the one `~gateway` `call` sponsor policy shape cover all four UA-8 registry writes — `register`, `setKemKey`, `storePqzPop`, `setPqzKey` — not `register` only (each is chain-free, signed by the UA and relayable by anyone, no fee, CTR-UA-0031). Why, cost and the split rule (min(block gas limit, relayer cap), testnet cap 64 M): CTR-UA-0031, owner rulings of 2026-10-30. Status: decided (owner); the node's call-table rows (`Rule::UaRegistry`, target `[[chains]] ua_registry`) and the `UA_REGISTER_SPLIT` refusal are built on `ua8` in `64c233d4`; the gateway route `POST /v1/ua/register` and the `~gateway` sponsor policy do not exist in code (no route, no sponsor-policy code) and are a node-stream TODO item.
