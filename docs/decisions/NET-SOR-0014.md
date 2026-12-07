### NET-SOR-0014 — Soroban adapter reports tx_fee and lane_balance
- old: R8-14 · status: current · owner: no · date: 2026-10-07 · normative: networks/soroban.md#NET-SOR-0014 · superseded-by: —

**Rule.** The Soroban adapter reports `tx_fee` (`feeCharged` from the `resultXdr` of `getTransaction`, for both `SUCCESS` and `FAILED`) and `lane_balance` (native balance of the lane and of the `fee_bump_lane`)
**Why.** Both hooks were left at their `None` default, so the gas-budget and minimum-balance breakers were blind on Soroban, while a `FAILED` transaction still pays inclusion and resource fees that are not refunded (NODE-LANE-0013).
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 240.
Change (2026-11-01, branch `ua8-soroban` B9a): **built**: `tx_fee`, `lane_balance`, landed failures counted, both limits required to start; see the B9a entries.
Change (2026-11-01, branch `ua8-soroban` B9a review, owner ruling I-1): `lane_balance` is the balance of the account that pays, under a fee bump the fee account alone, no longer the lane and the `fee_bump_lane`.
