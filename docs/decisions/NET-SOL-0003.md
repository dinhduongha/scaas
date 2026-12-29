### NET-SOL-0003 — Program-level meta-tx; native fee payer lane-only
- old: RS12-1 · status: current · owner: yes · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0003 · superseded-by: —

**Rule.** Solana uses a program-level meta-tx; the subject never sends a transaction on the hot path, and the native fee payer is only ever a relayer lane.
**Why.** A transaction the subject signs lives about 90 seconds, so it cannot be pre-signed for queued jobs, mandates or hour-long DEX orders; stretching it with the subject's own durable nonce would queue every operation of the subject across all programs, and transaction signatures are ed25519 only, so passkeys could not pay.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 697.
