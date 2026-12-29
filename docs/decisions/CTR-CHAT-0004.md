### CTR-CHAT-0004 — `PqChat` ids hash the signer and a nonce; nonces are per-scope bitmaps checked after the signature; replacing records carry `seq == stored + 1`
- old: — · status: current · owner: yes · date: 2026-10-25 · normative: contracts/pqchat.md#CTR-CHAT-0004 · superseded-by: —

**Rule.** Owner answer 7 of 2026-10-25: scoped nonces as bitmaps, any order, never locked, checked after the signature and then marked used. The scopes (3C-D5, controller call, owner may override): a session `(creator)`, an epoch or a leave `(sessionId, author)`, a message `(epochId, sender, device)` over `counter`, a topic `(owner)`, an entry or an edit `(topicId, author)`, each under its own `scaas/pqchat/v1/scope/…` tag. Topic updates, writer records and votes carry `seq`, accepted only at the stored `seq + 1` (topics spec P36).
**Why.** A forged record burns no nonce, a gap never blocks a later record, and a `seq` far ahead cannot lock a value.
**Cost if wrong.** A client that reuses a nonce in a scope loses that record (`PqChatNonceUsed`) and signs it again with another.
**Source.** owner 2026-10-25 (answer 7); UA-7 spec §4.3; topics spec P36; plan 3c (3C-D5), T84, T85, T88. Status: BUILT on branch `ua-mtx-merge` (EVM), UNAUDITED.
