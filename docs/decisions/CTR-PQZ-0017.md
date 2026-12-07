### CTR-PQZ-0017 — PQZ shielded supply and amount limits
- old: R286 · status: current · owner: no · date: 2026-10-06 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0017 · superseded-by: —

**Why.** `MAX_TOTAL_SHIELDED = 2^62` and amounts `< 2^64` keep `b' + v + fee < 2^64` for honest states.
**Cost if wrong.** The classical 2^54 rationale (BSGS) does not apply; raising further would break the digit argument.
**Source.** `history/specs/2026-10-06-pq-zether-design.md:364`

Change (2026-10-20, controller record): with `plainPending` removed the limit reads `totalShielded ≤ maxShielded` and `totalShielded · shieldScale == balanceOf(SHIELD_POOL)`; `initialize` also requires `confidentialFee + 8 · minDecoyFee < 2^64` and `< maxShielded`; an op 7 `decoyFee < 2^64` (`DecoyFeeOutOfRange`). Status: built (plan 5h Task 3).

Change (owner 2026-11-11, group 3t, [CTR-PQZ-0036](../contracts/pq-zero-knowledge.md#CTR-PQZ-0036); status: BUILT on `ua-mtx-3t`, UNAUDITED): the init row reads `confidentialFee + verifierFeeMax + 8·minDecoyFee < 2^64` and `< maxShielded` (`BadInit`), after `verifierFee ≤ verifierFeeMax` (`VerifierFeeAboveMax`); both are 0 on a `PRECOMPILE` token, whose row is today's.
