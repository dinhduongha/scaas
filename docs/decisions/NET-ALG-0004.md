### NET-ALG-0004 — Algorand: balances and records permanent, no local state
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0004 · superseded-by: —

**Rule.** No box deleted, no MBR refunded (a shrinking record keeps its MBR), lanes kept (non-pruning, so CTR-MTX-0004 /
NET-ALL-0001 hold by construction), `OptIn` refused (controller call accepted by the owner, wording 2026-10-28). Status:
BUILT (T11–T15, commits `b9e758d8` … `23c8530a`).
**Why.** One permanence rule with NEAR and the long-lived-balance families.
**Cost if wrong.** The relayer's MBR stays locked for good (18,900 µALGO per lane box).
**Source.** spec §0 row 5, §4.1.
