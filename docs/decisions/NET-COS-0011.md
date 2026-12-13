### NET-COS-0011 — extra must be empty outside trade
- old: R9-8 · status: current · owner: no · date: 2026-10-07 · normative: networks/cosmos.md#NET-COS-0011 · superseded-by: —

**Rule.** `extra` must be empty outside `trade`
**Why.** The token ignored `extra` on `pay` and `revoke`, so two payloads that differ only in `extra` authorised the same payment; with `extra` empty, the digest is the single key of one business operation.
**Source.** [history/specs/2026-10-03-net-cosmos.md](../history/specs/2026-10-03-net-cosmos.md) line 252.
