<a id="ARCH-POS-0010"></a>
### ARCH-POS-0010 — Client data platforms are out of scope
- old: — · status: current · owner: no · date: 2026-10-07 · normative: decisions/ARCH-POS-0010.md#ARCH-POS-0010 · superseded-by: —

**Rule.** SCaaS delivers finalized facts and operating data: the event feed, the job feed, metrics, usage reports and
disclosure openings. What a client builds on top of them is the client's platform and out of scope: landing tables in a
data warehouse, projections into operational, vector, knowledge-graph, semantic-metric or OLAP stores, AI tool
gateways, and an enterprise-wide multi-plane target architecture.
**Why.** Those layers depend on the client's data model and tooling; SCaaS stays a service whose interface is the
contracts plus the node's feeds ([node/indexer-feeds.md](../node/indexer-feeds.md), [node/ops.md](../node/ops.md)).
**Cost if wrong.** A client that wants these projections builds them from `/v1/events` and `/v1/jobs`; nothing in the
feeds prevents it.
**Source.** [history/blockchain.md](../history/blockchain.md) lines 38–48, 56–74; [history/plans/2026-10-07-docs-reorg.md](../history/plans/2026-10-07-docs-reorg.md) §2.5.
