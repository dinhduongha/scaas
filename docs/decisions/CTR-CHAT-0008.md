### CTR-CHAT-0008 — `PqChat` epochs: `parent + 1` from a complete parent in the same instance; at home the first child to complete takes the parent's slot; replicas store every complete child
- old: — · status: current · owner: yes · date: 2026-11-04 · normative: contracts/pqchat.md#CTR-CHAT-0008 · superseded-by: —

**Rule.** Owner D3 of 2026-11-04 with the home instance of D22: `rekey` needs the parent stored and complete in this instance and `epoch == parent.epoch + 1`; in the home instance (`homeChain == chain_uid`, `homeContract == address(this)`) the first child of a parent to complete takes `childOf(parent)`, after which any other child of that parent is refused or cannot complete there (`PqChatEpochTaken`); an incomplete child never takes the slot; every other instance stores every complete child and `childOf` reads zero.
**Why.** The version 1 order (highest number, then smallest id) let a removed member undo its removal.
**Cost if wrong.** A home chain that stops freezes the session's membership; its members start a new session elsewhere (O3).
**Source.** owner 2026-11-04 (D3, O3), 2026-11-07 (D22); UA-7 spec P9, P32; plan 3c T86. Status: BUILT on branch `ua-mtx-merge` (EVM, `43dd45f1`), UNAUDITED.
