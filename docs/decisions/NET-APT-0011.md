### NET-APT-0011 — Aptos DEX Market per pair
- old: RS11-10 · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0011 · superseded-by: —

**Rule.** Aptos DEX: one derived `Market` per pair, `min_nonce`/`filled` per market, a permissionless `sweep`, one pair per transaction.
**Why.** Per-market state means no global counter is written on the hot path (the lesson of NET-ALL-0013), and a market holds no funds between transactions, so anything sent to it can be swept without permission; entry functions take no structs, so one transaction carries one pair.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 664.
