### CTR-CHAT-0013 — `storeMessage`: an unsigned opaque payload per 8-byte hint, in state; `storedCount`, `storedAt`, `storedRange` at most 16 per page
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: contracts/pqchat.md#CTR-CHAT-0013 · superseded-by: —

**Rule.** Owner D15 of 2026-11-05: `storeMessage(uint8 v, bytes8 hint, bytes env)` by anyone appends `abi.encode(v, hint, env)` as one blob to the list of `hint`, checking only `v == 1` and the blob's size, with no signature, membership or nonce; it stays in `PqChat` (3C-D2, controller call, owner may override). Owner 2026-11-10: `storedRange(hint, offset, limit)`, the limit clamped to `STORED_RANGE_MAX` = 16, an offset past the end empty.
**Why.** The chain as one of the session's stores, replicated at one blob per chain, with no epoch replica needed there.
**Cost if wrong.** Spam pays its own gas and clients drop it; on-chain readers see the hint, which links an epoch's stored messages across every chain they are copied to.
**Source.** owner 2026-11-05 (D15), 2026-11-10 (stored range); UA-7 spec P29; plan 3c (3C-D2), T87. Status: BUILT on branch `ua-mtx-merge` (EVM, `d14a78b5`), UNAUDITED.
