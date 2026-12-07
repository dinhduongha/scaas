### CTR-CHAT-0003 — `PqChat` records are typed EIP-712 structs in the portable domain `DS_C`, signed under `PURPOSE_PQCHAT` and checked by `requirePortable`
- old: — · status: current · owner: yes · date: 2026-11-04 · normative: contracts/pqchat.md#CTR-CHAT-0003 · superseded-by: —

**Rule.** Every `PqChat` record is a typed struct with named fields in `DS_C` ("SCaaS PqChat", "1", no chain id, no address); its author signs `uaMessage(kind, PURPOSE_PQCHAT, typed(record))` as a `UASig` (a single key, or an `msig` by quorum); the contract verifies it through the registry's `requirePortable`. The type strings are those of `PqChatTypes.sol`, pinned against `smartcontracts/vectors/pqchat/`.
**Why.** A record is the same bytes in every instance on every chain (owner answer 4 of 2026-10-25); `requireAuthorized` checks only chain-bound digests, so the registry gained the portable view (O1).
**Cost if wrong.** A type-string change is a new release and new vectors in every client; a record cannot be bound to one instance.
**Source.** owner 2026-10-25 (answer 4), 2026-11-04 (O1); UA-7 spec P7, §4.1; topics spec P35; plan 3c T84, T85. Status: BUILT on branch `ua-mtx-merge` (EVM, vectors `16490e2a`, contract `e5cb6d2c`, the device field `bytes16` `40c7a3c7`), UNAUDITED.
