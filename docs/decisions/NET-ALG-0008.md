### NET-ALG-0008 — Algorand: apps raise their own opcode budget with relayer-paid inner calls
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0008 · superseded-by: —

**Rule.** Ruling T12-budget (controller 2026-10-28; **deviates** from spec §4.6's top-level-only model): every account
entry and signature check calls `ensure_budget(cost + 1,000, GroupCredit)`, inner budget calls paid by fee pooling,
never from an app's account; the relayer's fee per inner call is in the quote. On algod 5.0.5 inner transactions pool
256 per group, so the ceiling (about 180,000) never binds. Observation (Task 20, recorded by the controller):
`token.mtx_pay_meta`'s pre-work and the router's tail after its inner pay do not raise their own budget; they pass
because the node's group carries resource budget calls and one appended bare call per "dynamic cost budget exceeded"
(NET-ALG-0017); contracts unchanged, an `ensure_budget` there is left to the owner (TODO.md). Status: BUILT (`944ba770`;
node `98ada747`).
**Why.** A relayer that does not know an app's cost still gets a group that runs; the fee counts each inner call.
**Cost if wrong.** Higher relayer fees per msig op; a third-party relayer without budget calls is refused by simulate
on the two paths (no loss).
**Source.** near-algorand Task 12 report (fix 1), Task 20 report (concern 1, fix 1); ledger rulings T12-budget, T20.
