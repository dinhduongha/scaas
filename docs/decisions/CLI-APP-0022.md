### CLI-APP-0022 — Chain identity and metadata verified
- old: R173, R173a, R173b, R173c · status: superseded · owner: no · date: 2026-10-07 · normative: — · superseded-by: CLI-RPC-0003, CLI-SDK-0015

**Rule.** Chain identity and token metadata are verified, not trusted.
**Why.** A third-party RPC can forge every read.
**Cost if wrong.** One extra call per token and chain.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 127.
Change (2026-12-02, through NET-ALL-0022's Change of that day; owner: yes; status: BUILT on branch `chain-uid-derived` (plan T4, 0dbc08687, UNAUDITED); spec `superpowers/specs/2026-12-02-chain-uid-derived.md`): EVM and Hedera: the word derived from block 0 and the chain id must equal the chain profile's `chain_uid`; old, the block 0 hash.

**Superseded 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). An endpoint answers only for the configured chain ([CLI-RPC-0003](CLI-RPC-0003.md), built); chain profiles are pinned data and the chain is asked, never assumed ([CLI-SDK-0015](CLI-SDK-0015.md)). The text as it stood: [history](../history/specs/2026-12-30-app-console-and-dapp.md). The id is not reused.
