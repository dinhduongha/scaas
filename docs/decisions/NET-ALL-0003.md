### NET-ALL-0003 — Head-of-line table and anti-lock test
- old: R62 · status: current · owner: no · date: 2026-10-05 · normative: networks/README.md#NET-ALL-0003 · superseded-by: —

**Rule.** Every adapter states how it avoids head-of-line blocking, and every family passes the anti-lock test.
**Why.** A sequence is strictly ordered, so one stuck transaction (fee below the mempool floor, or a nonce gap) blocks everything queued behind it; with a single key that means a dead relayer until someone intervenes, and one key also caps throughput at about one transaction per block.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 535.; [research/_USER-DECISIONS.md](../research/_USER-DECISIONS.md) line 1538
