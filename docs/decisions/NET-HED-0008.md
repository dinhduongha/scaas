### NET-HED-0008 — Hedera runs lane_runner, one tx per lane
- old: R6-1 · status: current · owner: no · date: 2026-10-03 · normative: networks/hedera.md#NET-HED-0008 · superseded-by: —

**Rule.** Hedera runs `lane_runner` (one transaction in flight per lane), with no pipeline, replacement or gap-fill.
**Why.** Hedera has no mempool: a transaction with a future nonce is refused with `WRONG_NONCE`, so pipelining, replacement and gap-fill have nothing to work with.
**Source.** [history/specs/2026-10-03-net-hedera.md](../history/specs/2026-10-03-net-hedera.md) line 289.

Change (2026-12-26, controller call; owner: no; status: BUILT on branch `node-pool-round`, UNAUDITED): the expiry read of [NODE-LANE-0009](NODE-LANE-0009.md) is an `eth_call` at a block named by hash (`{blockHash, requireCanonical}`), so the JSON-RPC relay must be 0.80 or newer; an older relay refuses the read and the job waits under `EXPIRY_UNREAD`, never `dead`. The version is from the relay's public source, not tested live.

Change (2026-12-26, controller call; from the recheck of `f8d4e7a52`, row RC-2; owner: no, the owner may override; status: SPECIFIED): **"no gap-fill" ends: one gap-fill, past the job's own deadline.** A transaction the relay took that never reached consensus leaves its nonce unused, and the serial lane sent nothing else while it followed it. Past the job's own `validUntil`, with the slot still unused, the lane sends a 0-value transfer of the lane key to itself at that nonce; its receipt puts the job back in `queued`, where [NODE-LANE-0009](NODE-LANE-0009.md) ends it, and the job's own transaction, should it reach consensus first, settles the job as ever. No pipeline and no replacement, as before. That the relay admits the transfer is from its public source (0.80.0 and 0.83.2), not tested live.
