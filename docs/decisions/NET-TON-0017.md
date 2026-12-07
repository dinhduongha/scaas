### NET-TON-0017 — Simulation reads balance, checks passkey locally
- old: R10-15 · status: current · owner: no · date: 2026-10-07 · normative: networks/ton.md#NET-TON-0017 · superseded-by: —

**Rule.** GRAM simulation reads the jetton balance and checks the passkey locally.
**Why.** `build` read neither the jetton balance nor the passkey, so an op certain to fail on chain was still signed and sent.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 245.
