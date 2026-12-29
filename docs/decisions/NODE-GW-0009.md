### NODE-GW-0009 — Door A takes the six signed `PqChat` topic records
- old: — · status: current · owner: no · date: 2026-11-28 · normative: node/gateway.md#NODE-GW-0009 · superseded-by: —

**Rule.** (Summary; normative [gateway.md](../node/gateway.md#NODE-GW-0009).) `POST /v1/op` takes `createTopic`, `updateTopic`,
`setTopicWriter`, `postEntry`, `editEntry` and `voteEntry` with `contract: "pqchat"` on an instance the guard's `pqchat` rule
accepts, fee 0 allowed, under the operator's switch `params.relay_pqchat_topics` (default on for a `private` chain, off for a
`public` one) and an hourly bucket per signing key (`params.pqchat_topics_per_hour`, 60), a call queued this hour answered
queued once; every other `PqChat` write stays a namespace's job.
**Status.** BUILT (`scaas-node` `gateway.rs`, test `door_a_takes_a_pqchat_topic_write`), UNAUDITED.
**Why.** The owner's ruling F3 relays topic writes by default; door A took a registered token's entries only.
**Cost if wrong.** A topic write that only a funded UA can make, or a door that relays a session's writes the owner did not name.
**Source.** Controller call 2026-11-28 under [CLI-PQC-0018](CLI-PQC-0018.md) F3 (owner 2026-11-27).
