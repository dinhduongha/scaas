### NET-SOL-0020 — Solana program immutable after initialize
- old: RS12-19 · status: current · owner: yes · date: 2026-10-07 · normative: networks/solana.md#NET-SOL-0020 · superseded-by: —

**Rule.** The Solana program is immutable after `initialize`.
**Why.** Owner decision: the node's safety arguments assume fixed code, and an upgrade key can rewrite every account's rules.
**Cost if wrong.** Every fix is a new program id and domain plus migration (owner accepted).
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 726.; [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 154
