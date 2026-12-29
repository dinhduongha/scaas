### CTR-CHAT-0030 — `PqChat` topics: `entryRows(ids, viewer)` returns a feed's rows in one call, without the bodies
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: contracts/pqchat.md#CTR-CHAT-0030 · superseded-by: —

**Rule.** Owner 2026-11-27 (G2): a view `entryRows(bytes32[] entryIds, bytes32 viewer)` returns per id, in order, `entryOf`'s fields without `body`, plus the latest version's `bodyLength`, `up`, `down`, the viewer's vote value and the direct reply count; `body` stays in `entryOf` and `versionAt`. Controller calls: at most `ENTRY_ROWS_MAX` = 64 ids (`pqchat-core`'s page size), refused above it with `PqTopicRows(count)` (a refusal by name, where the older list views clamp); an id not here is `PqTopicUnknown(id)`, as `entryOf`; the vote's `seq` is not in the row (`voteOf` before a vote).
**Why.** A feed page of 16 posts cost about 65 calls and a Top window of 256 about 308; with the rows about 2 and 8.
**Cost if wrong.** A view only: bytecode in `PqChatTopics` and a stub in `PqChat`; no state.
**Source.** owner 2026-11-27; research §8, §9. Status: BUILT on branch `pqchat-g125` (EVM), UNAUDITED.
