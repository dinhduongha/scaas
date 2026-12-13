### CTR-CHAT-0018 — `PqChat` topic lists live in state, append-only, paged as `(ids, total)`
- old: — · status: current · owner: yes · date: 2026-11-07 · normative: contracts/pqchat.md#CTR-CHAT-0018 · superseded-by: —

**Rule.** Owner 2026-11-07 (posts, replies and every index in state, listed by paged views): `topics`, `topicsByOwner`, `writersOf`, `posts`, `replies` and `byAuthor` answer `(start, count)` with at most `count` ids and the list's length; `count = 0` is the count view (3C-D8, controller call, owner may override, as the factory's index answers).
**Why.** No reader needs a log.
**Cost if wrong.** One slot per list entry.
**Source.** owner 2026-11-07; topics spec P42; plan 3c (3C-D8), T88. Status: BUILT on branch `ua-mtx-merge` (EVM, `84a1a363`), UNAUDITED.
