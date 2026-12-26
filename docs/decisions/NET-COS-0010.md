### NET-COS-0010 — Resubmit tx dropped from mempool
- old: R9-7 · status: current · owner: no · date: 2026-10-07 · normative: networks/cosmos.md#NET-COS-0010 · superseded-by: —

**Rule.** A transaction dropped from the mempool is resent
**Why.** CometBFT can evict a transaction at recheck; status then reads `Unknown` while the send was `Ok`, and the runner did not resend, so the lane sat idle until `valid_until` plus grace. Resending the same bytes is idempotent (code 19 means already in the mempool).
**Source.** [history/specs/2026-10-03-net-cosmos.md](../history/specs/2026-10-03-net-cosmos.md) line 249.
Change (2026-12-26, with the families' resend; owner: no, the owner may override; status: SPECIFIED, the code is on branch `node-lane-resend`, not compiled): the rule is every family's ([submit-lanes.md](../node/submit-lanes.md#resend-unseen)), and the wait is one figure on every family, a minute; `params.resubmit_after_blocks` (default 5) was never built and is not a parameter.
