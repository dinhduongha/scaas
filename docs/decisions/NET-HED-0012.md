### NET-HED-0012 — HederaAdapter reports tx_fee and lane_balance
- old: R6-10 · status: current · owner: no · date: 2026-10-07 · normative: networks/hedera.md#NET-HED-0012 · superseded-by: —

**Why.** As built the adapter implements neither (both default to `None`, `adapter.rs:112-118`; `hedera.rs` implements only `op_consumed/build/sign/submit/tx_status/…`), so neither `gas_budget` nor `min_relayer_balance` ever sees a Hedera sample; only the zero-balance check in `build` (`hedera.rs:163-166`) stops a drain loop. Tests: a failed receipt still adds to `spent`; a balance below the floor stops the lane taking work.
**Source.** [history/specs/2026-10-03-net-hedera.md](../history/specs/2026-10-03-net-hedera.md) line 307.

Change (2026-12-31, controller call, owner may override; owner: no; status: BUILT, UNAUDITED, branch `lane-metering`): both are built, in weibar, the relay's unit; a receipt without `gasUsed` or `effectiveGasPrice` is a fee unread, never 0.
