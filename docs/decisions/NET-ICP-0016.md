### NET-ICP-0016 — ICP finality is certification; the adapter's height is certified time in seconds
- old: — · status: current · owner: no · date: 2026-12-03 · normative: networks/icp.md#NET-ICP-0016 · superseded-by: —

**Rule.** A certified answer is final (depth 0). The adapter's height `h` is a second of certified time: `final_head` is the lowest, over the configured canisters, of the `/time` inside each one's newest tip certificate, minus one second; the events of `[from, to]` are the log blocks whose timestamp falls in the range, per canister in block order; `block_hash(h)` is `sha256("scaas.icp.head.v1" ‖ u64 h ‖ per configured canister by principal: P(id) ‖ u64 count ‖ tip hash)` over the blocks at or before `h`. Event rows carry the canister, the log block's index and hash, and the entry's `digest`. Status: SPECIFIED.
**Why.** The node's indexer works on heights and block hashes; time is the only ordered quantity ICP certifies across canisters.
**Cost if wrong.** A mapping the indexer cannot use means a change of the adapter trait, not of the canisters.
**Source.** `docs/superpowers/specs/2026-12-03-ua-icp-design.md` spec §0 row I27; §9.
