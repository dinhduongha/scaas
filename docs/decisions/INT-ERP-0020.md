### INT-ERP-0020 — Client status latency bounds
- old: NI:I4 · status: open · owner: no · date: 2026-10-07 · normative: integration.md#INT-ERP-0020 · superseded-by: —

**Rule.** INT-ERP-0020 — *Open (default applied).* Payment status latency is ≤ ~10 s while jobs are live and ≤ 1 min otherwise, from the cadence of INT-ERP-0018. Owner confirmation pending; the default stands.
**Why.** It follows from the sync cadence of INT-ERP-0018: a fixed one-minute interval plus a trigger 10 s after each push while jobs are live, without any node-to-ERP call.
**Open.** Owner decision pending; the default stated in the normative text applies.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 1613.
