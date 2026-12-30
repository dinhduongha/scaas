### CTR-PQZ-0083 — Every proof landing writes the proof's hash to state, on every PQZ token
- old: — · status: current · owner: yes · date: 2026-12-30 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0083 · superseded-by: —

**Rule.** Every proof landing of kinds 4, 5, 12 and 13 writes the hash of its proof into a word of contract state, on
every token: a token whose chain checks the proof itself (`PRECOMPILE`) and an `OFFCHAIN` token, whether its transactions
must carry the proof or may carry the hash alone ([CTR-PQZ-0082](CTR-PQZ-0082.md)). There is no branch on the mode or on
the setting. A pool link's `proofHash` (PFS-0031) is written on every token; its verifier epoch stays `OFFCHAIN` only.
**Why.** A proof is not kept in contract state, and calldata is history that a node may prune. The hash in state lets a
reader find the proof from another source and match it; it then verifies the proof as today.
**Controller calls** (owner: no, the owner may override each): the word and the view per record (a third word of the
debit record; a field appended to the pool's `Spend`, `StepA` and `Deposit` records); the debit record's `proofStore`
field keeps its two values.
**Cost.** 97,920 state gas a landing: 0.4 % of a confidential transfer's state gas, 6 to 14 % of a public pool
withdraw's (0.69 to 1.57 M by its tree position and options); one hash of the proof more on a `PRECOMPILE` pool operation. It is state gas, counted against the block limit. No ceiling is raised; a form near 2^24 or
the block limit is reported by the builder, and the verifier's `REST` figures move with the other pins.
**Weighed and not taken (owner 2026-12-30).** The same word in Zether's state: the contract checks a Zether proof
itself, and no Zether reader needs a landed proof later.
**Status.** SPECIFIED, nothing built, UNAUDITED.
