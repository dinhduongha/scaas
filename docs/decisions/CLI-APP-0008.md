### CLI-APP-0008 — Intent status is chain truth
- old: R157 · status: superseded · owner: no · date: 2026-10-06 · normative: — · superseded-by: CLI-SDK-0018

**Why.** The node is trusted for liveness, not truth.
**Cost if wrong.** one read per poll.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 111.

**Superseded 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). An operation ends only on a chain fact: [CLI-SDK-0018](CLI-SDK-0018.md). The text as it stood: [history](../history/specs/2026-12-30-app-console-and-dapp.md). The id is not reused.
