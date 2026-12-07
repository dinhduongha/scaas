### CTR-UA-0025 — No on-chain registration gate in v1
- old: UA:Q8 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/accounts.md#CTR-UA-0025 · superseded-by: —

**Why.** No on-chain registration gate in v1: node sponsorship limits bound spam; self-paid spam pays its own gas.
**Cost if wrong.** An immutable `IRegistrationPolicy` per generation is the fallback if spam becomes a problem.
**Source.** `history/specs/2026-10-06-universal-account-design.md:1402`
