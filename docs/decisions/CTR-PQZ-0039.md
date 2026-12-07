### CTR-PQZ-0039 — Op 7 is unsupported on an opening token at first
- old: — · status: current · owner: yes · date: 2026-11-13 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0039 · superseded-by: —

**Rule.** (Summary; the normative text is [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md#CTR-PQZ-0039).) `mtxConfidentialTransfer` (multi) reverts `OpUnsupported()` on an opening token; the later form is one group per leg.
**Status.** BUILT in `pqz-core` and the contracts (corrected by the core L0 review, 2026-12-02; it said "SPECIFIED; nothing built"; tests: [pq-zero-knowledge.md §9.6](../contracts/pq-zero-knowledge.md#pqz-key-classes)). UNAUDITED. Scope: EVM.
**Why.** A group's seed goes to each of its recipients, so legs sharing a group would read each other's amounts and tell decoys from payments.
**Cost if wrong.** No decoys on shared-key tokens until the later form exists.
**Source.** Owner rulings of 2026-11-13 (listed on CTR-PQZ-0037's Source line), here (9) questions 1-4 as proposed (op 7 unsupported at first); spec `superpowers/specs/2026-11-13-pqz-three-keys.md` K3-0005.
