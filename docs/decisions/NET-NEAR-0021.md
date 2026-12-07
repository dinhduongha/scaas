### NET-NEAR-0021 — NEAR: every transfer to an uncontrolled account budgeted as an implicit-account transfer
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/near.md#NET-NEAR-0021 · superseded-by: —

**Rule.** Ruling A (controller 2026-10-29; test-only chains, contract change allowed): no zero-amount refund or
return; every transfer a contract makes to an account it does not control (lanes, relayers, payers, the executor) is
budgeted for the implicit case by the common constant `IMPLICIT_TRANSFER_GAS`, measured 8.35 Tgas, pinned 10 (fix 1),
then 11 (fix 3, ≥ 1.2 × measured), added to `relay_hold`, `relay_release`, `relay_refund`, `on_hold`, `on_settle`, the
executor, DEX leg refunds and prune; the node's pins follow. Ruling I2: the node refuses to start when the chain's send
+ exec cost of that transfer (protocol config) exceeds the pin or the router / DEX `implicit_transfer_gas()` view
reports another pin. Findings behind it (T19): A — a transfer to a 64-hex account is charged as an account creation, so
every router job died "Exceeded the prepaid gas" in `relay_hold`; C — the node's 10 Tgas base did not cover a deposit
refund to the lane after a race (closed by the base 21). Status: BUILT (`b7ed5556`, `8c58cf8a`).
**Why.** Relayer lanes are implicit accounts by design (spec §3.7); the contract tests had used named relayers.
**Cost if wrong.** About 0.001 NEAR more prepaid per job, refunded when unused; a missed path would show in the e2e.
**Source.** near-algorand Task 19 report (findings A–C, fix 1, fix 3 I2); ledger ruling A;
`smartcontracts/near/runs/2026-10-29-near-sandbox-probes.txt`.
