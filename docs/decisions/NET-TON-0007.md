### NET-TON-0007 — Lazy key bind via SignedOp stateInit
- old: R10-5 · status: current · owner: no · date: 2026-10-03 · normative: networks/ton.md#NET-TON-0007 · superseded-by: —

**Rule.** The key binds lazily through the `SignedOp`'s optional `stateInit`.
**Why.** The public key must be proven by the owner's address, and checking the `stateInit` hash against the address does that without the subject sending a transaction.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 28.
