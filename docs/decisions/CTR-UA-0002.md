### CTR-UA-0002 — UA is a key-derived identifier, not a contract
- old: R290 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/accounts.md#CTR-UA-0002 · superseded-by: —

**Why.** A UA is an identifier derived from key data, like an EOA for every scheme: free, deterministic, the same on every chain, with nothing to deploy.
**Cost if wrong.** A contract per account costs a deploy per user per chain and is upgradeable state.
**Source.** `history/specs/2026-10-06-universal-account-design.md:93`
