### NET-ALL-0007 — e2e fakes return real token ids
- old: net-aptos:L2, net-solana:L2 · status: current · owner: no · date: 2026-10-04 · normative: networks/README.md#NET-ALL-0007 · superseded-by: —

**Rule.** End-to-end fakes return real token ids and refuse unregistered emitters.
**Why.** The GRAM and Hedera reviews found end-to-end tests that passed against fakes; a copy of the contract deployed elsewhere emits identical events, and only a fake that returns the real token ids and refuses strangers proves the indexer drops them.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 38; [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 42.
