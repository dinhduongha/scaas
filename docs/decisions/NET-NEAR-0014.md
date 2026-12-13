### NET-NEAR-0014 — NEAR: static relay_fee_<entry> wrappers for the token's fee-less entries
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0014 · superseded-by: —

**Rule.** NEAR atomicity (the owner left the best option to the controller → controller call): the fee-less signed entries the
router must serve live in the token and are fee-paid by static in-contract wrappers `relay_fee_<entry>` (entry, then
pay, one receipt). Task 9 choices (controller calls 2026-10-28, owner may override): 13 wrappers (12 entries +
`relay_fee_set_policy`); the pay runs through `routed_plan` with the token's id as marker (`relayer == Some(marker)`,
which closes a bound-payee settle through plain `mtx_pay`) and an explicit payee (open → predecessor, bound → `op.to`;
pre-flight ruling 2); `call = u8 len ‖ full method name ‖ Borsh(args)` (pre-flight ruling 6, as Sui / Aptos); salt =
`pay_op.extra`; each wrapper has a `relay_fee_<entry>_check` view returning `Check { error, storage_needed }` that
removes a double-counted lazy open and requires balance ≥ entry amount + pay amount; `relay_fee_paid {ref, target,
token, payer, payee, amount}` emitted last; no on-chain `relay_fee_ref` view; tests assert burnt ≤ 300 Tgas (pre-flight
ruling 1: the node's gas margin is config). No-op wrappers (a second cancel or revoke, cancel recovery without one, an
unknown key, a non-increasing invalidate) are refused: no fee for a no-op (owner rule 2026-10-28, metatx-split item 6);
revoking an expired unrevoked mandate and setting the same policy are state changes and are charged. A 12-member +
12-member msig wrapper (about 490 Tgas) cannot fit; it fails atomically and the node refuses more than 13 passkey
signatures per wrapper job; an up-front gas refusal in the contract is not built. Status: BUILT (`877fd95a`,
`a6433c0c`).
**Why.** Reading keys or settling a payment across contracts is asynchronous on NEAR; inside one receipt the entry and
its fee are atomic with no residual.
**Cost if wrong.** A missing wrapper means that entry is relayed without a fee (sponsored).
**Source.** spec §0, §3.8; near-algorand Task 9 report (choices 1–7) and review; `smartcontracts/near/runs/2026-10-28-near-relayfee-fix1.txt`.
