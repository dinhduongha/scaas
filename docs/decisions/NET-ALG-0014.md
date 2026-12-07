### NET-ALG-0014 — Algorand: approval programs reject update and delete
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0014 · superseded-by: —

**Rule.** No admin on the router; no app upgradeable: every approval program rejects `UpdateApplication` and
`DeleteApplication` (controller call, accepted by the owner); pre-flight ruling 11: the refusal is tested for every app;
deploy gate and node compare the approval and clear hashes with `artifacts.json`. Status: BUILT (T11–T15, gate
`8df92966`).
**Why.** An updatable router would be the bound relayer of every payment signed to it.
**Cost if wrong.** A fix is a new deployment (all chains are test-only).
**Source.** spec §0, §4.9, R10.
