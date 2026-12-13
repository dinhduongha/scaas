### CTR-AS-0024 — RECORD disabled: no record is live, FORCE stops, revokeOrder runs on the role
- old: — · status: current · owner: no · date: 2026-11-05 · normative: contracts/asset-suite.md#CTR-AS-0024 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T28 `3a0c99fb`; UNAUDITED. Test `test/as/Record.t.sol` (T8).
**Why.** Fable F-02: `revokeOrder` under `use(10)` reverted `FeatureNotSet` once the feature was disabled.
**Cost if wrong.** The audit trail is no longer writable after a disable, or a record-backed freeze outlives its basis.
**Source.** `superpowers/specs/2026-11-05-regulated-kinds.md` §13 RK-5, §3.3.
