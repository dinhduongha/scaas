### CLI-APP-0022 — Chain identity and metadata verified
- old: R173, R173a, R173b, R173c · status: current · owner: no · date: 2026-10-07 · normative: clients/app.md#CLI-APP-0022 · superseded-by: —

**Rule.** Chain identity and token metadata are verified, not trusted.
**Why.** A third-party RPC can forge every read.
**Cost if wrong.** One extra call per token and chain.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 127.
