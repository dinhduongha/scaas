### CTR-AS-0023 — A freeze's until never decreases except by unfreeze and revokeOrder
- old: — · status: current · owner: no · date: 2026-11-05 · normative: contracts/asset-suite.md#CTR-AS-0023 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T28 `3a0c99fb` (`RegulatedLib`, transitions T1-T9); UNAUDITED. Tests `test/as/Freeze.t.sol`, `Record.t.sol`.
**Why.** Fable F-04: the draft's `until = freezeUntil` let a record shorten a running freeze.
**Cost if wrong.** An issuer ends another's freeze by recording a short order.
**Source.** `superpowers/specs/2026-11-05-regulated-kinds.md` §13 RK-4, §3.3.
