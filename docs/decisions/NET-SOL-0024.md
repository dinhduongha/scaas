### NET-SOL-0024 — Reject crossOrigin true and topOrigin
- old: RS12-23 · status: current · owner: no · date: 2026-10-07 · normative: networks/solana.md#NET-SOL-0024 · superseded-by: —

**Rule.** The Solana passkey verifier refuses `"crossOrigin":true` and any `"topOrigin"`
**Why.** The Aptos verifier already refuses both fields, and the review found the Solana verifier did not.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 742.
