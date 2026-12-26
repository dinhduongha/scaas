### NET-NEAR-0025 — NEAR adapter: job fields, ids, statuses
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/near.md#NET-NEAR-0025 · superseded-by: —

**Rule.** Task 16 plan-open choices (controller calls 2026-10-29, owner may override): payload = hex of label ‖ Borsh
`MetaOp`, signature = hex Borsh(`Auth`); network = base58 genesis, chain key `near:<b58>`; tx ids `0x` + 64 hex;
sequence = access-key nonce + 1 (optimistic); price key `min_yocto_value`; jobs on configured tokens only; mined /
reverted only at FINAL, a failed receipt `Reverted` with no requeue; a router job past its deadline gets
`relay_timeout` every 120 s and is reported reverted 3,600 s past the deadline (also while in flight: T19 node fix 2);
events with inclusion block and outcome-order `log_index`; Transfer rows per holder move; the block hash of a skipped
height = the last earlier block; the tx vector from near-primitives 0.38.0 (deposit 2^127 + 1); per-token key sets
logged (pre-flight ruling 11). Status: BUILT (`3a53404e` … `8f2d2ac6`, `43782d33`).
**Why.** One shape with the other families' adapters; NEAR has no write simulation, so the views and FINAL decide.
**Cost if wrong.** A field rename is a client and ERP connector change.
**Source.** near-algorand Task 16 report (plan-open choices 1–11), Task 19 report.
Change (2026-12-26, controller call; owner: no, the owner may override; status: SPECIFIED, no code): **a `Failure` that is an `InvalidTxError` never ends its job `reverted`** ([NODE-LANE-0026](NODE-LANE-0026.md), point 2; review row ALL-9). It leaves the access key's nonce unwritten, so that transaction never ran, and the same bytes can pass later. Until the nonce, read at or above the block, is at or past the transaction's, or the signing block hash expired, the job is `broadcast` and may be built again after the lane's pause; after it the mark decides: spent `consumed`, unspent built again. The escrow path's failed transaction the same. A `Failure` of any other kind has written the nonce and is final once the mark is read at or above its block. As built any failure is `Reverted`. Only `ShardCongested` and `ShardStuck` are rebuilt every pause; `NotEnoughBalance` and `LackBalanceForState` are decided, not guessed: by the balance and the cost the failure carries; too low is the lane's cause and holds that job alone (no attempt counted, none of the lane's places held, built again once the lane's balance covers it), the lane going on with every job its balance covers; enough is the job's (review row ALL-14). Any other kind counts as the job's until the sandbox run shows, per kind, that no field of a job forces it past the simulation: built again once, its second such failure the node's own refusal (review row ALL-11).
