### INT-ERP-0015 — Bus scope is a per-tenant client setting
- old: R73 · status: current · owner: yes · date: 2026-10-06 · normative: integration.md#INT-ERP-0015 · superseded-by: —

**Rule.** Bus scope is a per-tenant client setting delivered per job.
**Why.** Owner decision; the private window is 120 s rather than 300 s because with a 300 s token `validUntil` a 300 s window would never open.
**Cost if wrong.** A tenant that opts in exposes payer, payee, amount and timing to admitted peers of the matching class.
**Source.** [history/specs/2026-10-05-relayer-mesh-design.md](../history/specs/2026-10-05-relayer-mesh-design.md) line 73.
