### NET-SOL-0004 — Write-lock is the real lock
- old: RS12-2, net-solana:L12 · status: current · owner: yes · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0004 · superseded-by: —

**Rule.** On Solana the write-lock is the real lock: the hot path writes only the operation's own new PDA and the two parties' token accounts, and a write-set disjointness test is mandatory.
**Why.** Write-locks exist only while a block executes, so disjoint write sets give the anti-lock property by construction, while a hot writable account serialises its transactions, hits the per-account compute cap and raises the local priority fee. The owner made the disjointness test mandatory.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 698; [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 52.
