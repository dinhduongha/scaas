### CTR-CHAT-0011 — `postMessage`: a member of a complete epoch, the nonce scope `(epochId, sender, device)` over `counter`, one blob, the signature's hash in state and its bytes in the event
- old: — · status: current · owner: yes · date: 2026-11-04 · normative: contracts/pqchat.md#CTR-CHAT-0011 · superseded-by: —

**Rule.** Owner D2 and D11 of 2026-11-04: `postMessage(PqChatMessage, UASig)` stores a message whose sender is a member of the complete epoch it names in this instance, refused at home once that epoch has a complete child (`PqChatEpochTaken`; UA-7 spec §6.3, controller 2026-11-10 on Fable review P1-1), as one blob of the record and its `sigHash` appended to the session's list; `PqChatMessagePosted` carries the signature and `messageId = typed(PqChatMessage)`; a message goes on chain only by its user's choice.
**Why.** Where the contract itself must enforce membership; the same record and id as on every other store.
**Cost if wrong.** Gas, and public forever: on-chain readers see the session, sender, device, counter, size and time.
**Source.** owner 2026-11-04 (D2, D11); UA-7 spec P16; plan 3c T87. Status: BUILT on branch `ua-mtx-merge` (EVM, `d14a78b5`), UNAUDITED.
Change (2027-01-01; owner: yes; status: SPECIFIED, not built, UNAUDITED): `postMessage` refuses a sender whose `leftIn` or `removedIn` flag is set on the epoch named, with `PqChatNotMember`, in every instance, before the signature check; a member taken back by a later epoch posts under that epoch. The text: [contracts/pqchat.md#gone-member-post](../contracts/pqchat.md#gone-member-post).
