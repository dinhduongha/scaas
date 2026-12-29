### CTR-CHAT-0019 — Every `PqChat` write is relayable by anyone, with a fee of 0 too; no record carries a fee, a deadline or a submitter
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: contracts/pqchat.md#CTR-CHAT-0019 · superseded-by: —

**Rule.** Owner answer 4 of 2026-10-25 (anyone submits, no fee in a record) and D17 (2) of 2026-11-05: the eleven signed writes (ten, and `remove` since CTR-CHAT-0020) do the same whoever submits them, and no write reads `msg.sender` except `initialize`; a payer pays a relayer beside the record through `RelayFeeRouter` (CTR-MTX-0027); the unsigned `storeMessage` and `addWraps` are relayed by the node only when paid or under the operator's lane policy (its rule in `node/job-api.md`).
**Why.** A relayer can refuse or delay, never forge or alter; an unsigned write could otherwise make a node pay for spam.
**Cost if wrong.** An unpaid unsigned write may find no relayer; its author submits it from its own account.
**Source.** owner 2026-10-25 (answer 4), 2026-11-05 (D17); UA-7 spec P7, P17; topics spec P44, P45; plan 3c T93 (node rows `b810e50b`). Status: BUILT on branch `ua-mtx-merge` (EVM and the node), UNAUDITED.
