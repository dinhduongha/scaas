### CTR-TOK-0011 — Fee-on-transfer-out and rebasing underlyings unsupported
- old: R143 · status: current · owner: no · date: 2026-10-06 · normative: contracts/token-wrappers.md#CTR-TOK-0011 · superseded-by: —

**Why.** Fee-on-transfer-out and rebasing underlyings break 1:1 accounting; they are refused rather than half-supported.
**Cost if wrong.** Supporting them silently would make reserves drift from supply.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:144`
