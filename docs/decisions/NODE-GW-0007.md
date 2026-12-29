### NODE-GW-0007 — Every SCaaS contract bound to the chain's chain_uid
- old: — · status: current · owner: no · date: 2026-10-08 · normative: node/gateway.md#NODE-GW-0007 · superseded-by: —

**Why.** `chain_uid` is the salt of every SCaaS domain; a contract cannot read its own genesis hash after block 256, so a wrong constructor value can only be caught off chain. The node compares each contract's `chainUid()` with the RPC's genesis hash and the chain profile at activation and every start, and reads per-user wallets and accounts before relaying for them.
**Cost if wrong.** Correct signatures fail on a mis-deployed contract, or — if the value equals another chain's — signatures replay across chains.
**Source.** [history/specs/2026-10-07-metatx-generic.md](../history/specs/2026-10-07-metatx-generic.md) §3 MG-4, MG-6; §13 L-12(b).
