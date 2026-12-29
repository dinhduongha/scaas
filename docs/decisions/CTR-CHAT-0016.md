### CTR-CHAT-0016 — `PqChat` entries: posts and replies one record; bodies in full in state; edits as versions by the author; a reference to another instance stored as given, never checked
- old: — · status: current · owner: yes · date: 2026-11-07 · normative: contracts/pqchat.md#CTR-CHAT-0016 · superseded-by: —

**Rule.** Owner D19, D20 and Q1 of 2026-11-07: a post by the owner or a writer, a reply by anyone while `openReplies` (else the owner or a writer) to an entry of the same topic in this instance, depth unbounded; `mediaType` 1–64 B, a non-empty body always in state; `ref` all zero or with `chainUid`, `pqchat` and `entryId` set, never verified; an edit is version `count + 1` by the original's author and keeps the original's place, reference and votes; a longer text goes as replies by the same author.
**Why.** Content must not depend on logs or off-chain bodies; edits keep history.
**Cost if wrong.** About 1.57 M state gas per KiB of body (owner accepted, D20); a reference may point at nothing.
**Source.** owner 2026-11-07 (D19, D20, Q1); topics spec P33, P35, P38; plan 3c T88. Status: BUILT on branch `ua-mtx-merge` (EVM, `84a1a363`), UNAUDITED.
