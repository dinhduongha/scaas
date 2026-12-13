### NET-ALG-0010 — Algorand mandate: own app, the owner's funding pay is the open
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/algorand.md#NET-ALG-0010 · superseded-by: —

**Rule.** Pre-flight ruling 4: the mandate app holds the funded amount as its own token balance under its app address
and moves it by inner `arc200_transfer`; no new token entry. Task 13 pre-flight (controller 2026-10-28): delegate
Holder first; one-shot; `payLane(pay_ref)` nonce 0; revoke by owner or delegate, no nonce; permissionless
`mandate_refund` after revocation or expiry; no pay-meta entry; no-op refused; exact MBR; verify by inner call to the
account app fixed at creation. Ruling T13-open: one owner signature — the funding `mtx_pay` is the open (`to` = the
mandate app, `pay_ref` = the mandate id, `extra = sha256(token ‖ id ‖ terms)`); op 13 is dropped on Algorand, NEAR keeps
it (a recorded cross-family difference). Ruling C1: the owner signs the funding op with `relayer = to` = the mandate app
address and `mtx_mandate_open(token, op, auth, terms, fund_mbr)` runs it as an inner group; rule 7 refuses it elsewhere
(`test_funding_only_through_the_open`). Ruling I1: every mandate event carries the token app id. Ruling m3: revoke is not
a value op (`verify_key`). Ruling parity: a refund of 0 is refused on both families. Choices: state box keyed (token,
id) with no SCaaS-token check (a fake token reaches only its own mandates); the payee's token box is created at open by
a 0-amount inner transfer; no owner lane; refund only after expiry or revocation, closes the mandate; pay logs
`MandatePaymentSettled(token, Ua(id), pay_ref)`. Status: BUILT (`c9a0b197`, `e734340e`, `d7d9d540`).
**Why.** One signature opens and funds; the app, not the token, holds the mandate.
**Cost if wrong.** A client builds an Algorand open as the funding pay, a NEAR open as op 13: two code paths.
**Source.** near-algorand Task 13 report (choices 3–10), review; ledger rulings T13-open, C1, I1, m3, parity.
