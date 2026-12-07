### NODE-IDX-0006 — Repeated entryRef: node flags, client checks
- old: NI:I6 · status: current · owner: yes · date: 2026-10-07 · normative: node/indexer-feeds.md#NODE-IDX-0006 · superseded-by: —

**Why.** Owner: both — the client system must know about an overpayment so that the business can later decide to refund the payer. The node already indexes every `PaymentSettled`, so one uniqueness check per `(chain_key, token, entryRef)` serves every client; the client keeps its own check because a node only knows the history it has indexed. The field name `repeat_of` is chosen here.
**Cost if wrong.** Without the flag each client re-implements duplicate detection and some miss overpayments; without the client check a new or restored node would hide a repeat whose first payment it never indexed.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 1615.
