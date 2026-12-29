### INT-ERP-0006 — Portal terms fee NONE, relayer restricted
- old: R10 · status: current · owner: no · date: 2026-10-05 · normative: integration.md#INT-ERP-0006 · superseded-by: —

**Rule.** Self-service payment terms use fee `NONE` and `MODE_RESTRICT_RELAYER` to the company relayer, `fee = 0`, and a server-chosen validity (default 300 s).
**Why.** Restricting the relayer is the default for money flows and B2B fees are zero; it trades payer self-submission for front-run safety.
**Cost if wrong.** If the company relayer is down, users cannot submit themselves; signatures expire after 300 s, so payment is delayed, not lost.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 696.
