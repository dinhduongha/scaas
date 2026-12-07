### NET-SUI-0005 — Many keys, origins, guardian per account
- old: RS7-3 · status: current · owner: no · date: 2026-10-07 · normative: networks/sui.md#NET-SUI-0005 · superseded-by: —

**Rule.** A Sui account has many keys, many origins and a guardian with delayed recovery.
**Why.** With one key and fixed origins, losing the key or changing an origin bricks the account, and its derived id cannot be opened again.
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 274.; [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 42
