### NET-APT-0009 — Hand-written BCS, TS SDK vectors
- old: RS11-7 · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0009 · superseded-by: —

**Rule.** Aptos transactions are hand-written BCS, hashed before sending, with vectors from the TS SDK.
**Why.** The `aptos-sdk` crate pulls in all of `aptos-core`, a very large dependency tree that risks running out of memory on a shared build machine and pins its own tokio and rustc versions; hashing before sending lets the lane journal the transaction as signed.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 660.
