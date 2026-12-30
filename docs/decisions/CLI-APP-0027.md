### CLI-APP-0027 — Untrusted text sanitised
- old: R179 · status: current · owner: no · date: 2026-10-06 · normative: clients/app.md#CLI-APP-0027 · superseded-by: —

**Why.** With an open factory anyone can deploy "USDC".
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 133.

**Change 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). The sources are the console's: what a node reports, gossip and audit fields, peer labels.

**What left with the dApp (2026-12-30).** The rule's token half is not the console's: the labels of a token's origin in a review ("curated by this deployment", "created via the open factory (anyone can)", "unverified") and the example of a spoofed symbol (USDC). The SDK's review model names a token's origin now ([CLI-SDK-0035](CLI-SDK-0035.md)).
