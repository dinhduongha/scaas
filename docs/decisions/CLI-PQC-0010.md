### CLI-PQC-0010 — An envelope that arrives while the seed is locked is kept and processed at unlock: never dropped, never answered
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/pqchat-core.md#CLI-PQC-0010 · superseded-by: —

**Rule.** (Summary; normative [pqchat-core.md](../clients/pqchat-core.md#CLI-PQC-0010).) Kept up to a bound per session, the rest re-read from the room's history after unlock; nothing the sender sees depends on the lock.
**Status.** SPECIFIED. UNAUDITED.
**Why.** The Matrix sync loop runs while the seed is locked; the SDK review's F27 fix, which moved with the chat module to `pqchat-core`.
**Cost if wrong.** Messages lost at every lock, or a lock state visible to senders.
**Source.** Fable's SDK review of 2026-11-17, F27; owner 2026-11-17, `pqchat-core` reversed too (the rule moves with the module); [spec](../superpowers/specs/2026-11-17-pqchat-core.md) §6.1.

Change (2026-11-17, Fable's review of `3a5ece097` applied, with the coordinator's calls; status: SPECIFIED): new: every `net.scaas.pqchat.v1` event is kept up to the bound while locked, a locked restart included, and those of rooms no accepted session binds are dropped only after unlock (K26).
