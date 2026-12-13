### NET-SOL-0019 — Finalized; standard JSON-RPC indexer
- old: RS12-18 · status: current · owner: yes · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0019 · superseded-by: —

**Rule.** Solana finality is commitment `finalized` with the slot as cursor; the indexer uses standard JSON-RPC (`getSignaturesForAddress` + `getTransaction`), events through `emit_cpi!`, filtered by program id, event authority and the registered tokens; missing history is an error.
**Why.** Owner choice: standard JSON-RPC works on the test validator, self-hosted nodes and any hosted RPC with history, while Geyser needs a dedicated RPC node and provider webhooks lock in a vendor with unverifiable completeness. Only our program can sign with its event authority, so a copy at another program id is dropped.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 721.
