### NODE-IDX-0009 — Doorbell: a signed, content-free ping per API key
- old: — · status: current · owner: yes · date: 2026-11-08 · normative: node/indexer-feeds.md#NODE-IDX-0009 · superseded-by: —

**Rule.** Owner 2026-11-08: an API key may register one `https` URL; when a feed of its namespace gains items the node sends a ping `{namespace, feed, head_seq, at}` signed by HMAC with that key, carrying no job or event data; the client then reads `/v1/jobs` and `/v1/events` from its cursor. The feeds stay the only source of truth. Outbound guard fails closed: `https` only, no loopback, link-local, private or multicast address after DNS, no redirects, short timeouts, a per-namespace rate limit, its own worker. PLANNED (node round P4).
**Why.** Clients get low latency without a polling worker, while a lost ping loses nothing and a ping leaks nothing; the guard keeps a client's URL from reaching the operator's internal network (SSRF).
**Cost if wrong.** Planned. Without the guard, a tenant could make the node call internal services; with data in the ping, a wrong URL would leak job state.
**Source.** owner 2026-11-08, Change on ARCH-POS-0005.
