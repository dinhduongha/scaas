### NET-TON-0012 — Events authenticated by derived wallet address
- old: R10-10 · status: current · owner: no · date: 2026-10-07 · normative: networks/ton.md#NET-TON-0012 · superseded-by: —

**Rule.** GRAM events are authenticated by the derived wallet address.
**Why.** Jettons have no central log; authenticating the emitter by its derived address stops a fake contract from emitting fake events or clogging the indexer, with no RPC per event.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 33.
