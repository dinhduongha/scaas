### NODE-GW-0011 — The EVM doors are durable: an accepted item is a `~gateway` job row, committed before its answer
- old: — · status: current · owner: no · date: 2026-12-25 · normative: node/gateway.md#NODE-GW-0011 · superseded-by: —

**Rule.** (Summary; normative [gateway.md](../node/gateway.md#NODE-GW-0011).) An item `POST /v1/op` or `POST /v1/ua-metatx`
accepts is one `job` row in `~gateway`, the row the job API holds for the same payload, under the origin key
`gateway/gateway/<intent_id>` (the node's typed digest; a `call`'s `call_hash`), committed before the `202`. A repeat is
answered `200` with the stored state before anything is simulated; the queue is bounded by `~gateway`'s `max_live_jobs`
(`429 QUOTA`); a restart loses no accepted item; nothing is sent without a committed `signed` row; no gateway route cancels a
row; a row that has a journal entry is never `dead` by the clock, only at its gap-filler's receipt.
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
