### NET-NEAR-0023 — NEAR: the quote is prepaid gas plus deposits
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/near.md#NET-NEAR-0023 · superseded-by: —

**Rule.** Final quote ruling (controller 2026-10-29, superseding its two earlier quote rulings NET-NEAR-0080 and -0081):
no lane-receipt term; quote = prepaid gas (its static gas already holds `IMPLICIT_TRANSFER_GAS`) × the node's gas price
+ the attached deposits, + one `relay_timeout` for a router job; the e2e invariant is quote ≥ the lane's NEAR balance
decrease per job kind. Owner precedent 2026-10-28: the fee covers the relayer's known costs. Status: BUILT
(`8c58cf8a`).
**Why.** A contract transfer to the lane is paid from the lane's own prepaid gas (already quoted) and system gas
refunds cost the lane nothing; counting receipts over-priced router jobs about 3× and refused honest payers.
**Cost if wrong.** A missed paid receipt; the balance-delta assertion catches it.
**Source.** near-algorand Task 19 report (fix 2, fix 3 I1), review I1; `smartcontracts/near/runs/2026-10-28-near-e2e.txt`.
