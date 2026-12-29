### NET-SOL-0015 — Anchor 1.x with LiteSVM
- old: RS12-13 · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0015 · superseded-by: —

**Rule.** The program uses Anchor 1.x, built with `cargo build-sbf` and tested with LiteSVM; no Anchor v2 alpha, no native/Pinocchio.
**Why.** The largest class of Solana program bugs is missing account checks, which Anchor generates from declared constraints; native or Pinocchio code saves compute but every check is hand-written, and the compute budget has room. LiteSVM runs inside `cargo test` without a validator, which keeps memory use low.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 713.
