### CTR-CHAT-0029 — `PqChat` topics: every entry and every edit keeps its block time in the slot it already has
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: contracts/pqchat.md#CTR-CHAT-0029 · superseded-by: —

**Rule.** Owner 2026-11-27 (G1 of the public-topics UI research, §8): `postEntry` stores `postedAt = uint64(block.timestamp)` in the free 64 bits of the entry's slot (`record | depth << 160 | postedAt << 192`) and `editEntry` stores `editedAt` beside each version's pointer (`record | editedAt << 160`), no new slot; `entryOf` returns `postedAt` and the latest edit's `editedAt` (0 before one), `versionAt` the original's `postedAt` and that version's `editedAt` (0 for version 1). Records, typehashes and vectors unchanged. Controller calls: the field names and their place at the end of `EntryView` and of `versionAt`'s return.
**Why.** A client ranks by time ("Hot", "Active") and shows when an entry and an edit landed from state alone; the slots had the room, so the cost is a few hundred regular gas and no state gas.
**Cost if wrong.** A new `PqChat` release; the layout pin moves inside existing slots; the time is the block's as the chain reports it.
**Source.** owner 2026-11-27 (pre-tag order: G1, G2, G5 before the reset); research `2026-11-27-public-topics-ui.md` §1, §8, §9. Status: BUILT on branch `pqchat-g125` (EVM), UNAUDITED.
