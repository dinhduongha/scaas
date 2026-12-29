### NET-SOR-0016 — Soroban target: host authorizations of mtx_ functions
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: networks/soroban.md#NET-SOR-0016 · superseded-by: —

**Why.** The family form of NET-ALL-0026 to NET-ALL-0029: the encoding of both kinds, the verifier, and the map from each built entry and struct to its `mtx` name; programs are immutable, so it ships as a new deployment.
**Cost if wrong.** Clients, node and contract drift on names and encodings per family.
**Source.** `history/specs/2026-10-08-nonevm-metacall-design.md` §3 NM-2, NM-3, NM-5.
Change (2026-10-31, branch `ua-soroban` T6, T6b): the mandate names (`mtx_set_mandate`, `mtx_set_payee`, `mtx_revoke`, `mtx_withdraw`, `mtx_mandate_pay`) are **built** in the UA-Soroban deployment; the token's `pay` and the DEX's `settle` / `cancel` keep their names (plan-F2, NET-SOR-0021).
