### NET-ALL-0024 — Chain profile carries chain_uid and the DEX list
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: networks/README.md#NET-ALL-0024 · superseded-by: —

**Why.** Every SCaaS domain is salted with `chain_uid`, and the genuine DEXes are known only off chain (the token consults no on-chain DEX registry; the factory's `isDex` is advisory, CTR-DEX-0024; owner 2026-10-08); the signer and the relayer need both values from a source they control, not from a server answer.
**Cost if wrong.** Clients sign with the wrong salt (every signature fails) or for a phishing `dex`.
**Source.** [history/specs/2026-10-07-metatx-generic.md](../history/specs/2026-10-07-metatx-generic.md) §3 MG-4, MG-6; §4; §13 N-H1.
Change (2026-11-09, group 3i, owner Q1 B): a chain profile also lists its services, the `chain_contract` rows of kind `service` (the node's `[[chains.services]]` today, [NODE-JOB-0025](../node/job-api.md#NODE-JOB-0025)), advisory as the DEX list is: a client warns for a service off the list. Status: the node's config BUILT (T79 `711f4f35`); the chain profile's published list SPECIFIED.
