### NODE-DEX-0020 — The venue serves the markets the DEX takes by bit 29; late markets get the start loads
- old: — · status: current · owner: no · date: 2026-11-12 · normative: node/dex-venue.md#NODE-DEX-0020 · superseded-by: —

**Rule.** The node side of [CTR-DEX-0032](CTR-DEX-0032.md): bit 29
clear, every client market is served; set, the listed ones, the others wait for the DEX's own `FeatureDisabled(29)` log; an
unread bit serves nothing. A market whose check is unread at start is read again each watcher round. A market served late
gets the start loads (shapes, regulated legs, resting rows, unmined fills); an unread load fails the round.
**Status.** BUILT on branch `ua-mtx-fix2-contracts`, UNAUDITED; tests in `scaas-node/src/dex/venue.rs`
(`feature_disabled_29_opens_the_waiting_markets`, `a_market_unread_at_start_is_read_again_each_round`,
`market_rule_follows_bit_29_and_the_factory`).
**Why.** Fable check of the `ua-mtx-fix2-contracts` fixes: N-1 (the `FeatureDisabled` log never reached the reopen: no `encode_event` branch),
N-2 (a late market skipped the regulated and book loads), N-3 (a start-time transport error dropped a market until a
restart).
**Cost if wrong.** Fail closed either way: a market that should open stays unserved, or a regulated leg is planned without
its halt and the token reverts the settlement.
**Source.** CTR-DEX-0032 (owner 2026-11-12) and the Fable check of the `ua-mtx-fix2-contracts` fixes (findings N-1..N-3), fixed on the same branch.
