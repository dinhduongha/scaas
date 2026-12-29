### NODE-DEX-0083 — A DEX settlement job's gas limit is at most 2^24 + a state-gas allowance of 2^24
- old: — · status: current · owner: yes · date: 2026-11-30 · normative: node/dex-venue.md#NODE-DEX-0083 · superseded-by: —

**Rule.** (Summary; normative [dex-venue.md](../node/dex-venue.md#NODE-DEX-0083).) Under Amsterdam `mtxSettle`'s gas limit never
goes past `MAX_TX_GAS + DEX_SETTLE_STATE_GAS` (2^24 + 2^24), whatever `max_gas_per_tx` and the block allow; a settlement
that settles only above it is refused, nothing sent. The rule is the owner's ([ARCH-POS-0033](ARCH-POS-0033.md) (1)); the value
2^24 is a controller call (the owner may override).
**Status.** BUILT in round `gas-8037` (`guard::gas_capped`, its test in `submit::tests`), UNAUDITED.
**Why.** `TokenCall` caps an outside-token call's regular gas only; EIP-8037's reservoir (the gas limit above 2^24) is
what a hostile token draws state gas from, so the node bounds the reservoir per job.
**Cost if wrong.** A settlement needing more than about 171 new slots of state fails where it would have fit the block; or,
with no bound, a hostile token costs the relayer up to a whole block's gas per job.
**Source.** Owner 2026-11-30 (ARCH-POS-0033, after tasks 1-2): the node sets a state-gas allowance per DEX settlement job.
