### CTR-ZTH-0024 — Client balance-cache key includes the chain
- old: RS2-25 · status: current · owner: no · date: 2026-10-07 · normative: contracts/zether.md#CTR-ZTH-0024 · superseded-by: —

**Why.** The client balance-cache key includes the chain, so two chains with the same token address do not mix balances.
**Cost if wrong.** A shared cache shows wrong balances after a chain switch.
**Source.** `history/specs/2026-10-03-zether-design.md:676`
