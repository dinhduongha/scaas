### NET-SOL-0013 — Mandate opened by Account key; mref PDA
- old: RS12-11 · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0013 · superseded-by: —

**Rule.** A Solana mandate is opened by an Account key's signature; each `pay_ref` is consumed once through a prunable `mref` PDA.
**Why.** Opening by an Account key's signature needs no native transaction from the owner (NET-ALL-0002), and an `mref` PDA that can be created only once makes a second payment with the same `pay_ref` fail.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 711.
