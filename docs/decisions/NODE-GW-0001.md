### NODE-GW-0001 — Door A is not a free gas faucet
- old: CR-PD-3 · status: current · owner: no · date: 2026-10-07 · normative: node/gateway.md#NODE-GW-0001 · superseded-by: —

**Why.** A public door that relays fee-0 intents from fresh keys is a free gas faucet.
**Cost if wrong.** Lane gas drained, breaker trips.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 891.

Change (2026-12-25; owner: no, the owner may override; status: SPECIFIED in [gateway.md](../node/gateway.md#NODE-GW-0001)): the refusal of a fee-0 door-A intent on a `public` chain with no matching sponsor policy has a name, `FEE_ZERO_NOT_SPONSORED`, listed in [NODE-GW-0006](NODE-GW-0006.md)'s codes. Why: the pool intake gives three payment refusals (below the quote, a fee in a token that is no fee token, fee 0 on a `public` chain) and an implementer must not answer one for another ([NODE-JOB-0030](NODE-JOB-0030.md)'s Change of 2026-12-25); the rule itself is unchanged. Source: the spec writer's call under the owner's ruling of 2026-12-25 on the pool node plans' open point 2.
