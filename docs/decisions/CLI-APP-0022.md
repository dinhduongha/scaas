### CLI-APP-0022 — Chain identity and metadata verified
- old: R173, R173a, R173b, R173c · status: current · owner: no · date: 2026-10-07 · normative: clients/app.md#CLI-APP-0022 · superseded-by: —

**Rule.** Chain identity and token metadata are verified, not trusted.
**Why.** A third-party RPC can forge every read.
**Cost if wrong.** One extra call per token and chain.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 127.
Change (2026-12-02, through NET-ALL-0022's Change of that day; owner: yes; status: BUILT on branch `chain-uid-derived` (plan T4, 0dbc08687, UNAUDITED); spec `superpowers/specs/2026-12-02-chain-uid-derived.md`): EVM and Hedera: the word derived from block 0 and the chain id must equal the chain profile's `chain_uid`; old, the block 0 hash.
