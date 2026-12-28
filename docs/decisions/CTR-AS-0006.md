### CTR-AS-0006 — Global pause up to 7 days with cooldown
- old: R205 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/asset-suite.md#CTR-AS-0006 · superseded-by: —

**Why.** A global pause lasts at most 7 days with a cooldown, so it cannot become a permanent lock.
**Cost if wrong.** Unbounded pauses trap holders indefinitely.
**Source.** `history/specs/2026-10-06-asset-suite-design.md:111`

Change (owner 2026-12-27; owner: yes; status: BUILT, UNAUDITED, tests `smartcontracts/evm/test/as/AdminRefs.t.sol`): the latest reference of a pause and of an
unpause is kept in state, one word; no history
([PFS-0023](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0023), [ARCH-POS-0049](ARCH-POS-0049.md)). The
reference stays required; a pause that runs out writes nothing. Its layout is a controller call (2026-12-27; owner:
no, the owner may override): one word appended to the regulated storage, and a byte that names the act in the free
bits of the word that holds `pausedUntil`.
