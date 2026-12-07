### NET-TON-0006 — Network domain = config 19 global id
- old: R10-4 · status: current · owner: no · date: 2026-10-03 · normative: networks/ton.md#NET-TON-0006 · superseded-by: —

**Rule.** The GRAM network domain is the `global_id` read on chain from config parameter 19
**Why.** GRAM addresses are identical across networks (same code and data), so a network id is required, and config parameter 19 cannot be faked.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 27.
