### CTR-PQV-0016 — PqVault supports both paths: a vault is portable or chain-bound from its creation
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0016 · superseded-by: —

**Rule.** Owner 2026-11-17, ruling N1 (PqVault and later apps go by path (A) and path (B), so both are supported): a vault is portable (path A, the registry's open app namespace, replicas) or chain-bound (path B, `requireAuthorized`, one instance, no replica); everything else is shared.
**Status.** SPECIFIED, nothing built (pqvault plan Part V). UNAUDITED.
**Why.** PqVault runs on both paths an app can take (CTR-UA-0045).
**Cost if wrong.** About 300–600 B of runtime and one mode read (2,100 gas) per signed write; a chain-bound vault is as available as its one chain.
**Source.** owner 2026-11-17 (relayed by the coordinator); spec `superpowers/specs/2026-11-17-pqvault.md` §3, §5.15.
