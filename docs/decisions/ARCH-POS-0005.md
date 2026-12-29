### ARCH-POS-0005 — The node is independent of any ERP
- old: R87, owner:2026-10-06:node-independent · status: current · owner: yes · date: 2026-10-06 · normative: decisions/ARCH-POS-0005.md#ARCH-POS-0005 · superseded-by: —

**Rule.** `scaas-node` never connects to an ERP. Every ERP, portal or application is one client among others: it
pushes jobs to the node's job API and reads the node's feeds. The node's control plane is its own store and admin API;
every node is "standalone". This supersedes the earlier design in which the node claimed jobs from an ERP database and
the ERP stayed the control plane.
**Why.** One product serves many ERPs; a node that depends on one ERP's database, models and RPC is a component of
that ERP, not a service. Keeping the journal, configuration and feeds in the node's own store also keeps
journal-before-broadcast local, without an ERP round trip.
**Cost if wrong.** The ERP learns job and chain state by polling the feeds instead of being called; the client's sync
schedule bounds the delay.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 109; [history/SCaaS-2026-10-07.md](../history/SCaaS-2026-10-07.md) line 37.

Change (2026-11-08, owner, status: decided, PLANNED for node round P4): "the node never calls a client" gains one exception, the optional doorbell of [NODE-IDX-0009](../node/indexer-feeds.md#NODE-IDX-0009): a signed ping per API key with no job or event data, after which the client reads the feeds. Data webhooks and callbacks stay refused; the feeds stay the only source of truth.
