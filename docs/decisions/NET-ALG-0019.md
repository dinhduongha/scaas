### NET-ALG-0019 — Algorand: ed25519 lanes at m/44'/283'/0'/0'/i', no head-of-line
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0019 · superseded-by: —

**Rule.** Lane keys fully hardened (controller call 2026-10-28, spec §11; README's `m/44'/283'/0'/0/i` corrected);
no account sequence, so no head-of-line; `LastValid` within the op's `valid_until` from the measured round time; lanes
funded to at least `min-balance`; the breaker keeps spent txids 1 h (`SPENT_KEEP`; deriving it from `MaxTxnLife` ×
round time is a follow-up). Status: BUILT (`b35de637`).
**Why.** ed25519 SLIP-10 has no non-hardened derivation.
**Cost if wrong.** On a chain slower than 3.6 s per round the breaker can miss a fee mined after pruning.
**Source.** spec §4.5, §11; near-algorand Task 17 report and review.
