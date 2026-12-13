### INT-ERP-0017 — Client kills locally only if never pushed
- old: R98(client) · status: current · owner: no · date: 2026-10-06 · normative: integration.md#INT-ERP-0017 · superseded-by: —

**Rule.** The client kills a job locally only if it was never pushed; otherwise it cancels on the node, by uid or by origin.
**Why.** The ERP's own veto went away with its journal; a compare-and-set on the node gives the same one-winner guarantee for our lanes, and a published job may already be landed by peers.
**Cost if wrong.** During a node outage a kill switch waits for the node, at most until the job's `valid_until`.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 121.
