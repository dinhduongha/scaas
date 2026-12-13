### NET-NEAR-0016 — NEAR: escrow DEX, relayer-bound, fill-or-kill; a failed counter-leg closes the order
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0016 · superseded-by: —

**Rule.** The NEAR DEX is an escrow (NET-TON-0009 class), settlement relayer-bound (CTR-DEX-0009, README §11 item 6, no
exception): order-level `relayer`; the lane calls the DEX, which calls each `token.mtx_trade` (Cosmos pattern) (controller
call, owner: the controller chooses). Task 8 choices and rulings (controller calls 2026-10-28, owner may override):
`settle_id = sha256(digest(op_a) ‖ digest(op_b))`; `mtx_trade`'s fourth argument `receiver: Holder` registers the
payout receiver and cannot redirect it; leg deposit refunds go to the signer; a refused leg returns false; orders keyed
(holder, lane, nonce), any nonce ≥ `min_nonce`, close once, order lanes separate from payment lanes; cancel (op 14) and
invalidate (op 15) shaped as revoke; one settle per leg digest; settle keeps 2 yocto and splits the deposit equally;
views `order_closed`, `min_nonce`, `*_check`, DEX `pending(settle_id)`; `refund_expired` on a done entry prunes it;
events carry the leg digests. Ruling T8-I1: a failed counter-leg **closes** the order (funds come back), recorded in
README §11; clients bind orders to a relayer by default. Ruling T8-I2: the DEX derives each leg's static gas from its
auth (`leg_gas` = base + 25 Tgas per passkey signature + 1 per ed25519 / secp256k1; base 6, 16 after T19 fix 1, 17
after fix 3) and refuses `settle` below 9 + 18 + both legs; a backstop that forwards a panicked leg's share at prune is
not built. Ruling M4: a passkey field above 1 KiB is refused on a leg. Never add a contract account (the DEX, the
router) as a `near-account` msig member. Status: BUILT (`69dd08bd`, `85f9060e`, `c5aa5614`; `leg_settle` view
`32121167`).
**Why.** Two tokens are two contracts: one receipt cannot move both legs; binding to a relayer stops a copier from
inserting its own pair.
**Cost if wrong.** Griefers can cancel open (unbound) orders for gas; re-opening an order on refund would be a
redesign; an authenticator with a `clientDataJSON` above 1 KiB cannot trade on NEAR.
**Source.** spec §0, §3.6; near-algorand Task 8 report (choices 1–9), review, rulings T8-I1 / I2 / M4;
`smartcontracts/near/runs/2026-10-28-near-dex-fix2.txt`.
