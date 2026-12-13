### INT-ERP-0019 — Client halts sync on store change
- old: R110(store-loss) · status: current · owner: no · date: 2026-10-06 · normative: integration.md#INT-ERP-0019 · superseded-by: —

**Rule.** The client halts sync on a store change.
**Why.** A recreated or rewound store has no record of signed jobs, and a blind re-push can re-sign intents whose old outer transactions are still in a mempool (funds stay safe, gas is lost).
**Cost if wrong.** One manual step after disk loss or restore.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 135.
