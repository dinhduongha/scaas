### NET-NEAR-0015 — NEAR: escrow relay-fee router with an executor and a callback; refund wins
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0015 · superseded-by: —

**Rule.** Cross-contract targets go through an escrow router with a callback (the TON pattern; the owner left the best
option to the controller → controller call); refund wins whenever success is not provable; the router forwards a
relayer-attached `target_deposit` and the executor holds nothing after settlement (controller call, owner: the controller
chooses); `RELAY_TIMEOUT_S` = 3,600. Task 10 choices (controller calls 2026-10-28, owner may override): `relay_hold`
reuses `routed_plan` with the router as marker and takes the relayer explicitly; the Rust parameter is `pay_ref`
(pre-flight ruling 10); the attached deposit = entry storage + payee registration + 2 yocto + `target_deposit`
(a short deposit is refused, nothing held); `relay_release(pay_ref)` pays the payee stored at hold; `held` keyed
(router, pay_ref); the router's `ref` uses `op.network`; the executor appends a trailing 0-yocto transfer so the router
reads the target's own receipt (success = the target's receipt succeeded, child-promise failures included, tested); no
NEP-616 `refund_to` is assumed; `Pending` holds id, target, amount, deposit, stage (Hold / Call / Settle / Owed) and
owed; every callback checks the entry's id and stage (first fix: a late callback pays nothing; entry 306 → 314 B);
`relay_gas` = the fixed part + signature gas + `target_gas`; args ≤ 16,384 B; `relay_check` quotes for a 64-character
relayer; `pending` is keyed by `ref`; no admin, no access key. Status: BUILT (`1862c8b0`, `e23f4390`; pins raised by
T19, NET-NEAR-0021).
**Why.** NEAR has no cross-contract atomicity (spec §10 R1, one rule with TON): only the target's own result can
release the fee, and a lost callback must never charge the payer.
**Cost if wrong.** The recorded residual: a target that succeeds and whose callback is lost is refunded at timeout (the
relayer worked unpaid).
**Source.** spec §0, §3.8; near-algorand Task 10 report (choices 1–12), review m1–m6;
`smartcontracts/near/runs/2026-10-28-near-router-fix1.txt`.
