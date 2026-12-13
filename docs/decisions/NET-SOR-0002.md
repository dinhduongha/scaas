### NET-SOR-0002 — Ledger expiry computed without RPC
- old: R8-1 · status: current · owner: no · date: 2026-10-03 · normative: networks/soroban.md#NET-SOR-0002 · superseded-by: —

**Rule.** The ledger expiry is computed without RPC as a safe upper bound.
**Why.** The ERP makes no chain RPC (NODE-STO-0003), and ledgers close no faster than one per second, so the anchor-based bound never expires before `valid_until`; overshooting only lengthens how long the host keeps the nonce.
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 64.
