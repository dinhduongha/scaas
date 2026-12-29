### CTR-TOK-0004 — Conversion rate num/den, rounding favours contract
- old: R133 · status: current · owner: no · date: 2026-10-06 · normative: contracts/token-wrappers.md#CTR-TOK-0004 · superseded-by: —

**Why.** Rates as `(num, den)` with rounding in favour of the contract keep reserves solvent under every rounding path.
**Cost if wrong.** Rounding in favour of users leaks value per operation and can drain reserves.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:84`
