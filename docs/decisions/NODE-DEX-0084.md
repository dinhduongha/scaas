### NODE-DEX-0084 — A match that does not fit one job for gas settles its longest clean prefix; a maker rests only with room for an ordinary taker
- old: — · status: current · owner: no · date: 2027-01-01 · normative: node/dex-venue.md#NODE-DEX-0084 · superseded-by: —

**Rule.** (Summary; normative [dex-venue.md](../node/dex-venue.md#NODE-DEX-0084).) When a whole intake match fails for gas
with no evidence against an order, the venue settles a prefix of the makers in the book's order that was itself simulated
clean, within 5 further simulations and 8 in one intake; the taker's remainder is handed back with the reason
`MATCH_SPLIT`; minimum fills, the closing rule and the fees hold for the prefix. An order is refused for good for gas only
when gas is shown to be the cause and the fewest makers at its minimum were simulated. One intake match takes at most 128
makers, the cut being a split. An order rests only if its own check leaves room under the
regular cap for an ordinary taker (the largest single-key cap of CTR-DEX-0026's table of which two fit). Cancels of makers with foreign
code go in a job of their own; a lane at the default gas cap on a DEX chain says at start-up what it cannot match.
**Status.** BUILT 2027-01-02 (`dex/venue.rs`, `dex.rs`, `guard.rs`).
**Why.** One settlement holds every maker a taker crosses, with no bound on their checks' gas: a taker that crosses more
than one job holds is refused although no order is at fault.
**Cost if wrong.** Two heavy makers at the top of a book refuse every taker that reaches both for as long as their orders
live; a large taker over many small makers cannot trade.
**Source.** Controller call 2027-01-01 (owner: no, the owner may override), a finding older than the second auditor's
node round (P2), with its P3 on the batched cancels; revised by controller call 2027-01-02 (owner: no) after the review of
the build.
