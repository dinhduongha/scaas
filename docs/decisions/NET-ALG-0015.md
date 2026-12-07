### NET-ALG-0015 — Algorand: resumable gated deploy, pending creates checked, orphan routers recorded
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/algorand.md#NET-ALG-0015 · superseded-by: —

**Rule.** Task 20 (controller 2026-10-29): order account → relayfee → tokens → mandate → dex; the lowest off-curve
router salt for the predicted id; every app address funded to its minimum; gate = hashes + account / router links +
executor + funding; the deployment file after the gate; resumable via a 0600 fsynced git-ignored resume file recording
each create before it is sent. Rulings on its review: I1 a pending create's parameters (decoded from its signed bytes)
must match the env before resend or adoption; I2 recovery via the funder's `created-apps`, no block scan (non-archival
algod); M1 the deployment file atomic and fsynced; M2 `executor.salt_lowest` recorded; M3 gate-only mode refuses a
token / mandate without `account=`, a dex without `relayfee=`; M4 rebuild once last-round ≥ LastValid; M5 GATE (a)
asserts reasons; M6 `scripts/e2e.sh` tears the localnet down on any exit. A router landing off its predicted id with an
on-curve executor is an orphan (128,500 µALGO locked each), recreated up to 3 times; it happened once on the localnet.
Status: BUILT (`8df92966`, `98ada747`).
**Why.** Algorand creates are signed by the funder and final, so the resume file guarantees one app per role.
**Cost if wrong.** A concurrent deploy by the same funder can be refused rather than resolved (N1–N4, TODO.md).
**Source.** near-algorand Task 20 report (fix 1); ledger rulings T20.
