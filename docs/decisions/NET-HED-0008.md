### NET-HED-0008 — Hedera runs lane_runner, one tx per lane
- old: R6-1 · status: current · owner: no · date: 2026-10-03 · normative: networks/hedera.md#NET-HED-0008 · superseded-by: —

**Rule.** Hedera runs `lane_runner` (one transaction in flight per lane), with no pipeline, replacement or gap-fill.
**Why.** Hedera has no mempool: a transaction with a future nonce is refused with `WRONG_NONCE`, so pipelining, replacement and gap-fill have nothing to work with.
**Source.** [history/specs/2026-10-03-net-hedera.md](../history/specs/2026-10-03-net-hedera.md) line 289.
