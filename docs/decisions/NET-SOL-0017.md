### NET-SOL-0017 — Hand-written tx v1, kit vectors
- old: RS12-15 · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0017 · superseded-by: —

**Rule.** Solana transactions are hand-written v1 transactions, with no `solana-sdk` and no new crate; vectors come from `@solana/kit`.
**Why.** `solana-sdk` brings a large dependency tree that risks running out of memory on a shared build machine (as for NET-APT-0009); v1 is required because passkey transactions and two-leg `settle` exceed the 1,232-byte legacy and v0 limit.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 716.
