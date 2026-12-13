### CTR-CHAT-0017 — `PqChat` votes: one per UA per entry, changeable; `up` and `down` counts in state
- old: — · status: current · owner: yes · date: 2026-11-07 · normative: contracts/pqchat.md#CTR-CHAT-0017 · superseded-by: —

**Rule.** Owner D21 of 2026-11-07: `voteEntry` with `value` −1, 0 or +1 and `seq == stored + 1` per `(entry, voter)`; one slot per `(entry, voter)`, a new value moves the counts (old − 1, new + 1); `scoreOf` returns `(up, down)`, never a combined score.
**Why.** Minimal public counts; one UA counts at most once per entry.
**Cost if wrong.** Votes count UAs, not people.
**Source.** owner 2026-11-07 (D21); topics spec P40; plan 3c T89. Status: BUILT on branch `ua-mtx-merge` (EVM, `39c3c6f1`), UNAUDITED.
