### CTR-UA-0021 — Holder binding by account-signed presentation
- old: R311, UA:Q14 · status: current · owner: yes · date: 2026-10-07 · normative: contracts/accounts.md#CTR-UA-0021 · superseded-by: —

**Why.** Holder binding is a presentation signed by the account under purpose `vp` (SD-JWT VC + KB-JWT `alg: scaas-ua`), ideally by a dedicated identity UA.
**Cost if wrong.** External SD-JWT verifiers accept these presentations only if they implement `scaas-ua`.
**Source.** `history/specs/2026-10-06-universal-account-design.md:271`, `history/specs/2026-10-06-universal-account-design.md:1415`
