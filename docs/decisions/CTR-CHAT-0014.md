### CTR-CHAT-0014 — `PqChat` recovery from state alone: `sessionsOf`, `epochsOf`, `latestEpoch` and paged views; no event and no client list; spam is the client's call
- old: — · status: current · owner: yes · date: 2026-11-10 · normative: contracts/pqchat.md#CTR-CHAT-0014 · superseded-by: —

**Rule.** Owner 2026-11-10 (in full in a Change on CTR-CHAT-0001): `sessionCount` / `sessionsOf(ua, offset, limit)`, one entry per member at `createSession` and per member a `rekey` adds, append-only; `epochCount` / `epochsOf(sessionId, offset, limit)`, epoch 0 first, then each epoch as it completes in this instance (at home the winning chain); `latestEpoch` the list's last entry; pages clamped at 128 ids; no on-chain consent step.
**Why.** A new or reinstalled device must recover from contract state alone, and contracts are never upgraded.
**Cost if wrong.** Two new slots per member at `createSession`, one per added member at a `rekey`, one per completed epoch.
**Source.** owner 2026-11-10; UA-7 spec P47; plan 3c T96. Status: BUILT on branch `ua-mtx-merge` (EVM, `b528c880`), UNAUDITED.
