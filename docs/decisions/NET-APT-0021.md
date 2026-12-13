### NET-APT-0021 — OOG rebuilt once at gas cap
- old: RS11-21 · status: current · owner: no · date: 2026-10-07 · normative: networks/aptos.md#NET-APT-0021 · superseded-by: —

**Rule.** A committed out-of-gas is rebuilt once at the gas cap, then `reverted`; every committed transaction is metered.
**Why.** A committed out-of-gas is billed in full, and a dispatchable asset hook can read the gas cap and burn gas only in the real transaction, so an unbounded rebuild made the lane pay on every attempt until `valid_until`, unseen by the hourly breaker.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 695.
Change (2026-12-03, owner: yes; status: SPECIFIED): an outcome in which the nonce was spent before the lane's transaction counts nothing on the subject ([NODE-LANE-0015](../node/submit-lanes.md#NODE-LANE-0015)'s Change of this date); a failure whose nonce did not move counts as before.
