### NET-ALG-0003 — Algorand token: an app-held ARC-200 ledger in boxes, not an ASA
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0003 · superseded-by: —

**Rule.** The token is an app-held ledger in boxes, not an ASA; ARC-200 through ARC-4 (owner 2026-10-28 for ARC-200;
the app-ledger form a controller call accepted by the owner). Task 11 choices (controller calls 2026-10-28, owner may
override): ARC-200 amounts uint256, `MetaOp` amount uint128, supply ≤ 2^128 − 1; the UA pool = `arc200_balanceOf(app
address)` = the UA total (beyond spec §4.2's "native holders only") and a seventh event `UaTransfer`; event order
[`PaymentMeta`], `MetaTransactionExecuted`, `arc200_Transfer` / `UaTransfer`, [`PaymentSettled`] (only in successful
groups, by construction); `approve` spender = the first foreign app whose address equals it; sender-is-app =
`caller_application_id ≠ 0` and `Txn.sender` = the caller's address; ARC-200 zero and self transfers allowed, `mtx_*`
refuse them; a zero-address receiver accepted (a burn-like lock); a bare `budget` method; a never-deployed probe app
for tests; plain py-algorand-sdk harness. Status: BUILT (`b9e758d8`, `08184a1b`).
**Why.** An ASA needs the receiver's opt-in, which a UA id cannot give.
**Cost if wrong.** ASA-only wallets do not show the token; a token redeploy to change the ledger.
**Source.** spec §0, §4.2; near-algorand Task 11 report (choices 1–12), review.
