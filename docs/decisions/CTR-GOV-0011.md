### CTR-GOV-0011 — "+0" on a plain transfer means no new read
- old: governance:plus0 · status: current · owner: yes · date: 2026-11-02 · normative: decisions/CTR-GOV-0011.md#CTR-GOV-0011 · superseded-by: —

**Rule.** The "+0" of [CTR-GOV-0003](CTR-GOV-0003.md) means: a plain `transfer` and `mtxTransfer` add no storage read, on every kind, pinned by a test on every kind.
**Note on the other reading.** A gas figure exactly equal to the previous one was considered and rejected. It cannot be met: every added selector reshapes the dispatcher, so the figure moves though no read was added (measured 0 to +23, and +110 on `WrappedPqzToken` with D2, `research/governance/prototype/RESULTS.md`). "No new read" is the more reasonable rule: a read is what every holder of every plain token would pay for a control their token lacks, it holds across releases, and it does not forbid adding an entry. Gas figures stay in the pins, with old and new in the commit.
**Status.** BUILT on branch `governance` (plan T1 `a678a770`): `PlusZero.t.sol` pins `transfer`, `mtxTransfer`, `transferToUA` and `uaExecuteTransfer` on every kind (GD-16); the selector audit `test/vectors/selector_audit.json` classifies every non-view entry of the governed contracts (plan T13 `d8f2e492`). The Change to CTR-AS-0017 (governance spec §12.1, applied 2026-11-04) is worded to this rule.
**Why.** Read literally, CTR-GOV-0001 already breaks CTR-GOV-0003.
**Cost if wrong.** Small dispatcher drift stays allowed; the gas pins show it.
**Source.** Owner 2026-11-02; `research/governance/permission-model-v2-attack.md` §4.
