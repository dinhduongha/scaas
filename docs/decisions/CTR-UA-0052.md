### CTR-UA-0052 — `bls12381-multi`: gas in two columns, the member cap 64, quoted by `per_item`
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0052 · superseded-by: —

**Status.** BUILT: measured (`00cf757bf`), the SDK's rows (`6e16ea8d3`).
**Why.** The cap is a state-gas judgement (≈ 20.5 M state at n = 64), gated on regular gas vs 75 % of 2^24; one constant on
every chain; inclusion is regular + state against a block's limit, which no figure assumes.
**Cost if wrong.** A chain whose block limit is below a 64-member registration cannot include it; the client registers a
smaller group.
**Source.** Owner 2026-11-19: Q4 as proposed; R2-Q2 (`per_member`, renamed `per_item` by I1 of the SDK gas round) approved;
the plan's choices 6 (forge gas rows without asking first: deterministic, not calibration) and 9 (`per_item = ⌈(g(64) − g(2)) /
62⌉`, `gas = g(2) − 2·per_item`, checked at all four points). Controller calls (owner auto-run 2026-11-19): (a) the state-gas
formula takes the measured form, `1,530 × (code bytes + 120 × new accounts) + 97,920 × new slots` (183,600 a new SSTORE2
contract); (b) where a point lies above choice 9's line (the verify row at n = 16, by 304 gas), the row's gas is the largest
`g(n) − per_item·n`, the slope kept, the line within 1,000 gas of n = 64 (`6e16ea8d3`); (c) an attached signature of unknown
kind in the SDK quote counts a group's `members` at the cap 64 (`ed0b3ab37`); (d) the registration's self-relay gas is the
quote's or, where more, the simulation's with the margin (G3's rule: the PoP check's gas pre-check asks the verifier's whole
`POP_GAS` up front, `ed0b3ab37`).
