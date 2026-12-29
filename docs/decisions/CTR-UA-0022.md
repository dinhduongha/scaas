### CTR-UA-0022 — Breaking dev-only migration from Zether registry
- old: R312 · status: current · owner: no · date: 2026-10-06 · normative: contracts/accounts.md#CTR-UA-0022 · superseded-by: —

**Why.** Migration from the built Zether registry is breaking and dev-only: the old registry and `AuthScheme` leave the build (backed up in `smartcontracts/evm/legacy/ua3/`, UA-3), Zether accounts re-register.
**Cost if wrong.** Dev balances are recreated by scripts; no production data exists.
**Source.** `history/specs/2026-10-06-universal-account-design.md:278`
