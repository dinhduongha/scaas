### CTR-CHAT-0006 — A `PqChat` session: the creator a member and an admin, KEM-holding members strictly sorted (at least 2), registered admins strictly sorted, the home instance named; the 2-member session is the main case
- old: — · status: current · owner: yes · date: 2026-11-04 · normative: contracts/pqchat.md#CTR-CHAT-0006 · superseded-by: —

**Rule.** UA-7 spec P8 (owner-accepted 2026-11-04) with the shapes of 3C-D6 (controller call, owner may override): members strictly sorted, at least 2, one wrap hash each, each holding its `keyId` in this chain's registry; admins strictly sorted and registered; the creator in both lists; `homeChain` and `homeContract` non-zero; `parents`, `sealedInfo` and padding not checked. Owner 2026-11-10: the main case is a 2-person chat; layout and gas are optimised for a 2-member session, its figures first in the gas rows; groups stay correct and tested, and no 1:1 gas is traded for a group feature.
**Why.** Only KEM holders can be wrapped to; sorted lists make the rekey test one pass; most chats are between two people.
**Cost if wrong.** A group feature that costs 1:1 gas is refused by this rule.
**Source.** owner 2026-11-04 (spec accepted), 2026-11-10 (1:1 first); UA-7 spec P3, P8, P47; plan 3c (3C-D6), T85. Status: BUILT on branch `ua-mtx-merge` (EVM, `e5cb6d2c`; the gas rows `81734769`, T90), UNAUDITED.
