### CTR-TOK-0008 — Decimals are display only
- old: R137 · status: current · owner: no · date: 2026-10-06 · normative: contracts/token-wrappers.md#CTR-TOK-0008 · superseded-by: —

**Why.** Decimals are display only; arithmetic uses raw units, so a decimals mismatch can never misprice a wrap.
**Cost if wrong.** Scaling by decimals inside the contract adds rounding paths and errors.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:115`
