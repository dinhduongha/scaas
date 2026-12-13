### NET-SOR-0006 — No multi-pair batch per Soroban tx
- old: R8-4 · status: current · owner: no · date: 2026-10-03 · normative: networks/soroban.md#NET-SOR-0006 · superseded-by: —

**Rule.** No multi-pair batch per Soroban transaction.
**Why.** A Soroban transaction is one host call, so a failure in one pair reverts the whole transaction and per-pair atomicity does not exist; the matcher sends one pair per transaction, in parallel across lanes.
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 139.
