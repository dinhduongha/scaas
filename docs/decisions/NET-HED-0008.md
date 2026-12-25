### NET-HED-0008 — Hedera runs lane_runner, one tx per lane
- old: R6-1 · status: current · owner: no · date: 2026-10-03 · normative: networks/hedera.md#NET-HED-0008 · superseded-by: —

**Rule.** Hedera runs `lane_runner` (one transaction in flight per lane), with no pipeline, replacement or gap-fill.
**Why.** Hedera has no mempool: a transaction with a future nonce is refused with `WRONG_NONCE`, so pipelining, replacement and gap-fill have nothing to work with.
**Source.** [history/specs/2026-10-03-net-hedera.md](../history/specs/2026-10-03-net-hedera.md) line 289.

Change (2026-12-26, controller call; owner: no; status: BUILT on branch `node-pool-round`, UNAUDITED): the expiry read of [NODE-LANE-0009](NODE-LANE-0009.md) is an `eth_call` at a block named by hash (`{blockHash, requireCanonical}`), so the JSON-RPC relay must be 0.80 or newer; an older relay refuses the read and the job waits under `EXPIRY_UNREAD`, never `dead`. The version is from the relay's public source, not tested live.
