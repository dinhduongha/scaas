### NET-NEAR-0019 — NEAR: every SCaaS account keyless, no upgrade path
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0019 · superseded-by: —

**Rule.** No admin on the router; no contract upgradeable: NEAR accounts keep no access key (controller call, accepted
by the owner). Deploy deletes every key after `new` and lane registration; the gate fails when `view_access_key_list`
is not empty; the node halts the chain on a keyed account. `check_no_authority.sh` scans every near-sdk 5.30.0
authority API (incl. `promise_batch_action_add_key`) by an explicit list, so `mtx_add_key` is not flagged; `new` is
`#[private]`; a whole-balance transfer action cannot be caught by the scan and stays a review item. Status: BUILT
(`839142fc`, deploy gate `43782d33`).
**Why.** An upgradeable router would be the bound relayer of every payment signed to it (CTR-MTX-0013).
**Cost if wrong.** A contract fix is a new deployment with new tokens (all chains are test-only).
**Source.** spec §0, §3.9, R10; near-algorand Task 4 and 19 reports.
