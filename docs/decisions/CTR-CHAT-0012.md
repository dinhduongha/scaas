### CTR-CHAT-0012 — The `PqChat` device id is a 16-byte UUID (`bytes16`), v7 or v4 at the client's choice, never parsed
- old: — · status: current · owner: yes · date: 2026-11-10 · normative: contracts/pqchat.md#CTR-CHAT-0012 · superseded-by: —

**Rule.** Owner 2026-11-10 (in full in a Change on CTR-CHAT-0001): the device id is a 16-byte UUID, v7 or v4 at the client's choice; nothing checks its version or variant bits; it is a field of `PqChatMessage`, its typehash and `messageId`, and a dimension of the nonce scope `(epochId, sender, device)`; the device makes it when it is linked or restored, a restored device always a new one, with no collision check on restore.
**Why.** 122 random bits need no allocation by an existing device.
**Cost if wrong.** On `postMessage` a v7 id makes the device's creation time (milliseconds) public, while a v4 id hides it; on `storeMessage` it stays inside the envelope either way.
**Source.** owner 2026-11-10; UA-7 spec P6, §4.1, §6.4; plan 3c. Status: BUILT on branch `ua-mtx-merge` (EVM; vectors `0083259c`, the contract half `40c7a3c7`), UNAUDITED.
