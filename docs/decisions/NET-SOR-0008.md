### NET-SOR-0008 — Token address is a per-family string
- old: R8-7 · status: current · owner: no · date: 2026-10-07 · normative: networks/soroban.md#NET-SOR-0008 · superseded-by: —

**Rule.** A Soroban token address is a per-family string.
**Why.** The token list was typed as an EVM address, which cannot hold the Soroban strkey (`C…`) contract address that `getEvents` filters on.
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 182.
