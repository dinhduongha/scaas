### NET-SUI-0003 — Account and Registry are derived objects
- old: RS7-1 · status: current · owner: no · date: 2026-10-03 · normative: networks/sui.md#NET-SUI-0003 · superseded-by: —

**Rule.** `Account<T>` and `Registry<T>` are derived objects.
**Why.** The ERP and the relayer compute the account id offline from the registry id and the payer address; the chain refuses a second claim, so it enforces one account per subject and coin type with no mapping table, and a registry derived per type stops anyone creating a second registry to split accounts.
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 272.
