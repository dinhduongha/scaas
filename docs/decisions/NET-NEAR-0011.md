### NET-NEAR-0011 — NEAR: balances and records permanent, lanes non-pruning, only escrow entries pruned
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0011 · superseded-by: —

**Rule.** No TTL, no deletion, no refund of a balance or record; lanes are kept, so CTR-MTX-0004 / NET-ALL-0001 hold by
construction; only the router's pending entries and the DEX's settle entries are pruned, each deposit returned to
whoever staked it (controller call, accepted by the owner, wording 2026-10-28). Status: BUILT (T4–T10, commits
`54b1cf6d` … `e23f4390`; lanes `36582104`, DEX prune `69dd08bd`, router entries `1862c8b0`).
**Why.** Pruning lanes would reopen pay-once after the horizon; escrow entries are working state with nothing left to
protect once settled.
**Cost if wrong.** Permanent lanes cost the relayer one lane record per payer and lane, for good (114 B for a UA
payer).
**Source.** spec §0 row 5; near-algorand Tasks 6, 8, 10 reports.
