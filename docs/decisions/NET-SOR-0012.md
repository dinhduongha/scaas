### NET-SOR-0012 — op_consumed reads host nonce key
- old: R8-12 · status: current · owner: no · date: 2026-10-07 · normative: networks/soroban.md#NET-SOR-0012 · superseded-by: —

**Rule.** `op_consumed` reads the host nonce key
**Why.** An auth entry submitted by someone else, or by the subject itself, consumes the nonce; reading the host nonce key lets the job end as `consumed` instead of `dead` or `reverted`, so the ERP never asks the payer to re-sign an operation that already ran.
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 236.
