### NODE-GW-0011 — The EVM doors are durable: an accepted item is a `~gateway` job row, committed before its answer
- old: — · status: current · owner: no · date: 2026-12-25 · normative: node/gateway.md#NODE-GW-0011 · superseded-by: —

**Rule.** (Summary; normative [gateway.md](../node/gateway.md#NODE-GW-0011).) An item `POST /v1/op` or `POST /v1/ua-metatx`
accepts is one `job` row in `~gateway`, the row the job API holds for the same payload, under the origin key
`gateway/gateway/<intent_id>` (the node's typed digest; a `call`'s `call_hash`), committed before the `202`. A repeat is
answered `200` with the stored state before anything is simulated; the queue is bounded by `~gateway`'s `max_live_jobs`
(`429 QUOTA`); a restart loses no accepted item; nothing is sent without a committed `signed` row; no gateway route cancels a
row; a row that has a journal entry is never `dead` by the clock: it leaves `signed` / `broadcast` only by a receipt at
its outer nonce, and only the gap-filler's puts it back in the queue.
**Status.** SPECIFIED (the pool round's shared part SH-1); the code is the in-memory queue of gateway.md's Transitional
sentence.
**Why.** The pool rules of door A rest on a journaled door ("Build when", both pool node specs), and the built door loses an
accepted item at a restart and has no durable digest guard. The family door of plan T28 already is that mechanism; the EVM
doors take it, with no second one.
**Cost if wrong.** An item answered `202` and never sent; the same intent sent twice after a restart; a row reported `dead`
while its transaction lands.
**Source.** Owner 2026-12-25: of the node parts the pool rules rest on that are not built, the pool round builds the durable
EVM door only (open point 1 of [the PQZ pool's node plan](../superpowers/plans/2026-12-09-pqz-anonymity-node.md#open-points-for-the-owner)
and [the Zether pool's](../superpowers/plans/2026-12-09-zether-anonymity-node.md#open-points-for-the-owner)). The text of
the rule is the spec writer's, from [NODE-GEN-0002](NODE-GEN-0002.md), [NODE-GEN-0004](NODE-GEN-0004.md),
[NODE-JOB-0002](NODE-JOB-0002.md) and the family door as built.

Change (2026-12-26; review of the node round's part 1, rows S-1 to S-4, each P2 verified in the code first, ARCH-POS-0037; owner: no; status: SPECIFIED): (1) the store holds the doors' rows from schema version 5: one migration brings `job.kind` (`ua_metatx`, `pqz_call`) and the digest check to store.md's, in the pool round's store migration, built before the door; no door row takes another kind. (2) The lease: the queue call filters by lane hint, hold and deadline; rows are offered by their last entry into `queued`, then `uid`; at lease the consumption read comes first; each round the chain's lanes end expired `queued` rows after the consumption read; a put-back with zero sends is no attempt. (3) `~gateway`'s `max_live_jobs` is counted per chain, so the store's live `~gateway` rows are at most the cap times the configured chains; the built `/v1/ops` door changes with it. (4) Stated: the answer to two posts of one digest with different bytes (`200`), the status of a digest live in another namespace (`404`), a `PqChat` record's deadline and key, the lease after a restart, the sender of the intake simulation, the second proof run of an `OFFCHAIN` debit as an accepted cost, and what a client does with a terminal row ([gateway.md](../node/gateway.md#door-lease)).

Change (2026-12-26; the check of the fix above, rows S-6 to S-14, each P2 verified in the code first, ARCH-POS-0037; owner: no; status: SPECIFIED): (1) an expired `queued` row ends through a lease (`queued → leased → consumed` or `dead`), by a lane that may lease it; the store's transition table and the JSON the clients share get no new step. The step runs whatever the breaker and the room in flight, rows that stay unreadable do not hold it, and a row with no consumption read or no buildable work ends `dead`. (2) A `signed` or `broadcast` row leaves that state for `queued` only by a receipt at its outer nonce: its own transaction's receipt settles it, only the gap-filler's puts it back, and from the gap-filler's row on only gap-fillers follow at the nonce; before, the text let a row be `queued` while its first transaction could still land. A journaled row the chain does not show at start is gap-filled and waits. (3) Every hash at a door row's nonce (the first, each replacement, the gap-filler) is a `pool_nonce_tx` row committed before it is sent, and the lane tracks all of them at start; `job.tx_hash` is the latest only. (4) Stated: a row whose digest is in flight is skipped before the claim and read past; the wait of a new row behind waiting ones (one round per window) as an accepted cost; the queue order's index and its time (`job.updated_at`) in the store migration ([gateway.md](../node/gateway.md#door-in-flight), [store.md](../node/store.md#door-store)).

Change (2026-12-26, controller call; owner: no; status: SPECIFIED): the expiry step's consumption read is taken at a block whose own timestamp is past the row's `valid_until`, by [NODE-LANE-0009](NODE-LANE-0009.md)'s rule of an expired job's end; with no such block yet the row waits a round.

Change (2026-12-26, controller call; owner: no; status: SPECIFIED): the expiry step's deadline is the one the chain enforces on the row's bytes, by [NODE-LANE-0009](NODE-LANE-0009.md)'s Change of the same day: the row's `valid_until`, when sooner, only stops its sends; a row that waits for a later signed deadline, or whose read failed, is held with the time of its next check and skipped until then; a row whose bytes carry no signed deadline ends at its own `valid_until`, `dead` with `SEND_WINDOW_CLOSED`.
