### CTR-GOV-0014 — Bits 13 and 14 stay unallocated; a party fixed at creation holds no bit; no tender rescue
- old: governance:bits-13-14 · status: current · owner: yes · date: 2026-11-02 · normative: decisions/CTR-GOV-0014.md#CTR-GOV-0014 · superseded-by: —

**Rule.** `DISQUALIFY` and `REVOKE_GRANT` are not contract-wide bits: those rights stay with the parties fixed at creation. Bits 13 and 14 are left unused and never reused. A party fixed at creation is not a holder of a bit, so a contract with only such parties does not take `GovernanceBase`. The tender keeps CTR-TND-0008: no owner, pause, upgrade or sweep, no rescue.
**Status.** BUILT on branch `governance` as far as it is code: bits 13 and 14 are absent from `GovernanceBits` and marked unused in `governance_bits.json` (plan T14); no contract whose parties are fixed at creation takes `GovernanceBase` (the tender, vesting, distribution and offer contracts are not built on EVM yet). It narrows v2's "every SCaaS contract that has rights".
**Why.** `DISQUALIFY` can send a bidder's deposit to `slashSink` and `REVOKE_GRANT` covers three different per-clone rights, so neither is reduce-only or one meaning.
**Cost if wrong.** A later contract wanting these as bits takes new numbers.
**Source.** Owner 2026-11-02; `research/governance/permission-model-gaps.md` §4.
