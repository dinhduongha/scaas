### NODE-IDX-0008 — The node keeps and serves the bytes of an `msig`'s member signatures
- old: — · status: current · owner: yes · date: 2026-11-03 · normative: node/indexer-feeds.md#NODE-IDX-0008 · superseded-by: —

**Rule.** Owner 2026-11-03: on EVM an `msig` keeps hashes of its `pop` and of each member signature (CTR-UA-0033 A, CTR-UA-0037); the bytes are only in `UAMemberSig`. The node indexes those events, keeps their bytes as long as the record lives, and serves them per `(ua)` and `(ua, index)`, with the `pop` rebuilt in `index` order, each checked against `memberSigHashOf` / `popOf` before it is served. SPECIFIED, not built.
**Why.** History expiry drops logs; without a keeper a copy of an `msig` record has no bytes to send.
**Cost if wrong.** A copy needs another archive of the logs, or the members sign again.
**Source.** owner 2026-11-03, relayed by the coordinator; spec `superpowers/specs/2026-11-02-msig-nested.md` N15.
