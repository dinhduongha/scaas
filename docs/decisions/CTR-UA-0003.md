### CTR-UA-0003 — 32-byte kind-tagged ids in canonical form
- old: R291 · status: current · owner: yes · date: 2026-10-07 · normative: contracts/accounts.md#CTR-UA-0003 · superseded-by: —

**Why.** 32-byte kind-tagged ids never collide with 20-byte native ids; a 20-byte truncation would allow a 2^80 grind between an EOA and a multisig policy.
**Cost if wrong.** 12 more calldata bytes per id (192 gas).
**Source.** `history/specs/2026-10-06-universal-account-design.md:100`
