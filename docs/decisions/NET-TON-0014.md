### NET-TON-0014 — Forward GRAM capped on every path
- old: R10-12 · status: current · owner: no · date: 2026-10-07 · normative: networks/ton.md#NET-TON-0014 · superseded-by: —

**Rule.** Forward GRAM is capped on every path (blocking).
**Why.** The adapter attached an uncapped amount, accepted an unsigned `extra.forward_nanoton` from job JSON, and the wallet forwards that GRAM to its owner, while the breaker counted only mined fees (NODE-LANE-0017).
**Cost if wrong.** Anyone who can place a job on a GRAM lane can drain the lane's GRAM; the review verdict was BLOCK until fixed.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 225.

Change (2026-12-31, controller call, owner may override; owner: no; status: the node's cap BUILT, UNAUDITED, branch `ton-forward-cap`; the metering of the value sent (NODE-LANE-0013) and the contract's `MAX_FORWARD_TON` stay SPECIFIED): (1) the default is 0.1 GRAM, was 0.05: the jetton wallet itself refuses a DEX leg under `MIN_LEG_TON` and a late cancel under `CANCEL_TON`, both 0.1 GRAM, so the old default would have refused every DEX leg. (2) The key is `params.max_forward_nanoton`; a value that does not read, or one below the node's own `forward_nanoton`, stops the chain at start. (3) The check is in the lane's own build, which every intake must pass before anything is signed, and refuses `VALUE_OUT_TOO_HIGH`. (4) It holds on a relay-fee job too, for the floor its payment signs and for the forward its relayed call carries on (a revoke's cancel), whether or not the token's fee rule converts. (5) The gateway still refuses GRAM by name: the value sent is not metered, and its node computes no op digest.
