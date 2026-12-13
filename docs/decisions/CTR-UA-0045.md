### CTR-UA-0045 — Apps sign records by two paths, both supported: the open portable app namespace and the chain-bound `requireAuthorized`
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: contracts/accounts.md#CTR-UA-0045 · superseded-by: —

**Rule.** Owner 2026-11-17, ruling N1 (PqVault and later apps go by path (A) and path (B), so both are supported): (A) one registry change before the freeze, an open portable app namespace, so any app gets portable (chain-free, replica-able) records without another registry change; (B) the existing chain-bound `requireAuthorized` path, no registry change, one instance, no replicas. PqVault and later apps use either; an app needs no SCaaS registration beyond its users' UAs, with or without `OpenFactory`. It replaces the proposal that `PURPOSE_PQVAULT` join `requirePortable`'s closed list (CTR-PQV-0003's V2, withdrawn the same day).
**Status.** BUILT on EVM (pqvault plan Part R): R1 `09000f2af` (the entry), R2 `5dfad16d3` (clientkeys, the vectors, `ua-rs`). UNAUDITED.
**Why.** The registry is never upgraded, so a closed portable list makes every later app wait for a registry generation; the chain-bound path is already open to any contract and purpose.
**Cost if wrong.** One more registry entry in the audit scope before the freeze; a third party's portable records rest on its own domain's design.
**Source.** owner 2026-11-17 (relayed by the coordinator); spec `superpowers/specs/2026-11-17-pqvault.md` §3 (N1), §4.1.
