### NET-TON-0015 — tx_id is TEP-467 normalized hash
- old: R10-13 · status: current · owner: no · date: 2026-10-07 · normative: networks/ton.md#NET-TON-0015 · superseded-by: —

**Why.** As built the code returns `ext.hash()` of the message as sent (`ton.rs:743-750`, looked up raw at `:994-997`); for seqno 0 (with `init`) the two hashes differ, and anyone relaying the BOC (TON Center, a proxy, a mesh peer) can re-wrap it (the envelope is not inside the W5 signature), so `follow` reports `dead` while the money moved. SPECIFIED. Test: a seqno-0 message with `init` ⇒ `tx_id ≠ ext.hash()`, a fake API finds it by normalized hash; a re-wrapped copy still yields `Mined`.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 235.
