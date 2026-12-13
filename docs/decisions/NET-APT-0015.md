### NET-APT-0015 — Indexer API as hint, reread fullnode
- old: RS11-15 · status: current · owner: yes · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0015 · superseded-by: —

**Rule.** The Aptos Indexer API is a hint; content is re-read from the fullnode, and the cursor never passes the indexer's processed version.
**Why.** Owner choice of the hosted Indexer API, trusted only for completeness; it has no `events` table, so it can only point at transactions, and content is re-read from the fullnode.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 675.
