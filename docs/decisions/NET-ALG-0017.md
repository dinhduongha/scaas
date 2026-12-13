### NET-ALG-0017 — Algorand adapter: discovery simulate with extra budget, budget calls as simulate reports
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/algorand.md#NET-ALG-0017 · superseded-by: —

**Rule.** Discovery simulate gets the extra opcode budget the group can still gain (700 × (16 − len)); the exact group
runs on its own (Task 20 node fix, test `discovery_simulate_has_the_budget_the_group_can_gain`); ruling I4: the exact
loop appends one bare budget call per "dynamic cost budget exceeded", each distinct by its empty box references, bounded
by the 16-transaction group, refused when full (spec §4.6); ruling I3: "balance B below min M" naming a lane is
retried, naming an app is a refusal; first Task 17 fix: msgpack depth 64 (real blocks about 35; 63 ok, 64 refused), no
measured round time ⇒ retried (Transport). Status: BUILT (`b872a831`, `8df92966`, `98ada747`).
**Why.** Found on real algod: discovery without the final group's budget calls refused valid UA pay-meta and msig relay
jobs.
**Cost if wrong.** A short group is refused, never landed: no loss.
**Source.** near-algorand Task 17 report (fix 1), Task 20 report (node fix, fix 1 I3 / I4).
