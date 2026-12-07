### NET-NEAR-0026 — NEAR adapter: relay-fee pre-checks close the known relayer-loss paths
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/near.md#NET-NEAR-0026 · superseded-by: —

**Rule.** Rulings on the Task 16 review (controller 2026-10-29; owner precedent 2026-10-28: fix relayer-loss paths when
solvable): I1 `op_consumed` None for router jobs; I2 router targets allowlisted (configured tokens, `params.dex`, strict
`params.relay_fee.targets` per method; a listed third-party target is vouched for by the operator), token targets
through `<method>_check` with the executor as caller, gas and deposit floors; I3 `earliest_block_height` bail; second
fix: a same-token value target needs balance ≥ amount + fee, the DEX's pair check replicated off chain and refused when
`pending(settle_id)` exists, `RELAY_EXPIRY_MARGIN_S` = 120 on payment / wrapped op / target op / DEX orders and legs, a
DEX `leg_settle(digest)` view (contract change `32121167`), deposit floor entry + 2 + 2 × the larger leg (the RPC's
`storage_amount_per_byte`), a token target's deposit == its `storage_needed`; the DEX has no `settle_check` (leg checks
and floors stand in); third fix: an unopened subject's payment passkey origins ⊆ those the entry opens it with, the
margin on `MandateTerms.expiry`, the node sets `target_deposit` / `target_gas` itself, the margin on plain pay jobs;
fourth fix: passkey origins parsed byte for byte as the contract's `origin_of` (31 parity rows), refusing what it would
not parse (cost: an honest odd-shaped `clientDataJSON` is refused; Chrome and Safari tested). Status: BUILT
(`a36dafa1`, `8bde594c`, `8cc5efbc`, `8f2d2ac6`).
**Why.** Each check closes a path where the relayer pays gas or stake for a call that fails or pays nothing.
**Cost if wrong.** A refused honest job (the payer re-signs with a longer validity or another target).
**Source.** near-algorand Task 16 report (fixes 1–4), reviews.
