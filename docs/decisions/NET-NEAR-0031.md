### NET-NEAR-0031 — NEAR DEX: relayer binding (CTR-DEX-0009) on the router path via the transaction signer
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/near.md#NET-NEAR-0031 · superseded-by: —

**Rule.** Final review ruling 2 (controller call 2026-10-29, owner may override): `Dex::new(executor)` fixes the
router's executor; an order bound to relayer R is satisfied when the predecessor is R, or when the predecessor is that
executor and `env::signer_account_id()` is R (R's own relay transaction). The node relays settles whose orders are
open, bound to its own lane or bound to the executor, and refuses to start when the DEX's `executor()` is not the
router's. near.md and dex.md state the rule (the old "router ops need `relayer = None`" now applies to token ops only).
Status: BUILT (`3ab2c3e3`).
**Why.** On the only paid path the predecessor is the shared keyless executor, so binding to it bound to anyone: an
observer could copy a taker's leg, pair it with its own counter-order and take the price improvement (the CTR-DEX-0009
threat), and T8-I1 griefing came back.
**Cost if wrong.** A lane-bound order cannot be relayed by any other lane (intended); a relay through a contract that
is not the DEX's executor fails; the signer check trusts the executor to call the DEX only from a router relay. The
signer check means "inside a transaction the lane signed", not "the lane chose this settle": an operator-listed
third-party target (or anything it calls) running inside the lane's transaction could call `router.relay(dex.settle(an
order bound to that lane, …))`; the exposure is limited to operator-listed targets (re-review N2).
**Source.** near-algorand final review part 1 I2; `smartcontracts/near/runs/2026-10-29-near-final-fix.txt`.
