### NET-SOL-0023 — Out of CU rebuilt once at max_cu
- old: RS12-22 · status: current · owner: no · date: 2026-10-07 · normative: networks/solana.md#NET-SOL-0023 · superseded-by: —

**Rule.** Compute exhaustion is rebuilt once at `max_cu`, then `reverted`; lane-side faults retry once without grief.
**Why.** Landed compute exhaustion and lane-side faults went back to the queue without limit, each landing costing the base fee plus a priority fee of up to 2,000,000 lamports, and the subject can steer the compute gap between simulation and the real transaction.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 740.
