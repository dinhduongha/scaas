### CTR-CHAT-0005 — Every accepted `PqChat` record is kept in full in state, in SSTORE2 blobs within the chain's code-size limit; events only notify, three carry the signature's bytes
- old: — · status: current · owner: yes · date: 2026-11-04 · normative: contracts/pqchat.md#CTR-CHAT-0005 · superseded-by: —

**Rule.** Owner D11 of 2026-11-04 and the topics ruling of 2026-11-07 (content in state, not in logs): a signed record is stored as `abi.encode(record, sigHash)`, `sigHash = keccak256(abi.encode(UASig))`, chained over several blobs when it exceeds one (3C-D3); a stored message keeps its raw payload; wraps are packed 1,688 B each with one slot per wrap. Only `PqChatMessagePosted`, `PqTopicEntryPosted` and `PqTopicEntryEdited` carry the signature (3C-D4). 3C-D3 and 3C-D4 are controller calls, owner may override.
**Why.** Never lose ciphertext; logs and history expire, state does not.
**Cost if wrong.** State gas for every byte; a mirror needs a record's signature bytes from its event, its author or an indexer.
**Source.** owner 2026-11-04 (D11), 2026-11-07 (topics); UA-7 spec P16, P29; topics spec P39; plan 3c (3C-D3, 3C-D4), T85, T87, T88. Status: BUILT on branch `ua-mtx-merge` (EVM), UNAUDITED.

Change (owner 2026-11-23, [CTR-CHAT-0023](CTR-CHAT-0023.md); status: BUILT on branch `pqchat-sigs`, UNAUDITED): on an instance whose setting is `sstore2` every session, epoch, leave and removal record and every posted message is stored as `abi.encode(record, sigHash, UASig)`, the signature's bytes in the record's own blob; a `none` instance keeps the form above.
