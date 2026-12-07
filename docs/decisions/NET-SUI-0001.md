### NET-SUI-0001 — Sui shared Account<T> + personal message
- old: R64 · status: current · owner: no · date: 2026-10-07 · normative: networks/sui.md#NET-SUI-0001 · superseded-by: —

**Rule.** Sui = a shared `Account<T>` per subject holding the balance, signed through `signPersonalMessage`; DEX settlement is two signed legs.
**Why.** Owned coins on Sui cannot be spent by anyone else, so the balance must sit in a contract object; a shared object per subject keeps contention within that one subject.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 537.
