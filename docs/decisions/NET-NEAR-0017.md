### NET-NEAR-0017 — NEAR: mandate in the token, one-shot, delegate Holder
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0017 · superseded-by: —

**Rule.** Task 7 choices (controller calls 2026-10-28, owner may override): (1) `MandateTerms` gains `delegate: Holder`
as its first field (README §3 item 2: the delegate is a Holder); (2) funds are held under `Holder::Ua(mandate id)`,
anyone may top the id up; (3) pay via `payLane(pay_ref)` nonce 0, `payment_settled.from` = the mandate id; (4) the
delegate's own passkey policy applies on pay, the owner's on open; (5) revoke once, by owner or delegate, no nonce; (6)
`mandate_refund(id)` permissionless after revocation or expiry, no `mtx` prefix; (7) one-shot, no epoch; (8) `extra` of
pay / revoke = `sha256([])`. Pre-flight ruling 9: the mandate id is inside `op.extra` = sha256 of the terms incl. the
id, the funded amount is `op.amount` and `terms.funding` must equal it. Ruling m3 (2026-10-29): a revoke is not a value
op, so the passkey policy never blocks it. Ruling parity (2026-10-29): a refund that would move 0 is refused, as on
Algorand. The same mandate id on two tokens is two mandates (the node keys by (token, id)). Status: BUILT
(`ea94accf`, `ead91409`, `d7d9d540`).
**Why.** A mandate in the token runs in the same receipt as its pay; a delegate `Holder` lets a UA or a native account
spend.
**Cost if wrong.** A different term layout is a token redeploy plus a vector regeneration.
**Source.** near-algorand Task 7 report (choices), review; Task 13 rulings m3, parity;
`smartcontracts/near/runs/2026-10-28-near-mandate-fix1.txt`, `smartcontracts/near/runs/2026-10-29-near-mandate-refund0.txt`.
