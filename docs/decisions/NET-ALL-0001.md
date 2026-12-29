### NET-ALL-0001 — Pruning families keep executed lanes for H
- old: CR-PD-4(pruning), CR-R3-8(pruning) · status: current · owner: no · date: 2026-10-07 · normative: networks/README.md#NET-ALL-0001 · superseded-by: —

**Rule.** Families that prune executed lane state keep an executed lane for at least the horizon H after the op's `validUntil`.
**Why.** At-most-once payment per request holds only while the executed lane is remembered: GRAM measures `validUntil` from execution, not from lane creation, so state pruned earlier than the issuance horizon would let a sibling signature on the same lane execute again. The prune delays equal the 30-day horizon today, so ERP-issued terms are safe.
**Cost if wrong.** Issuers that sign terms on a lane beyond H get no pay-once guarantee.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 901; [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 700.
