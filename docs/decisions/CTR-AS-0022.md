### CTR-AS-0022 — A relaxation proposal changes nothing until its confirm
- old: — · status: current · owner: no · date: 2026-11-05 · normative: contracts/asset-suite.md#CTR-AS-0022 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T24 `295e073b` (`disableFeature` returns `applied`), T28 `3a0c99fb` (the regulated mirror sync, I12); UNAUDITED. Tests `GovRelax.t.sol`, `test/as/Mirror.t.sol`.
**Why.** Codex 3: a void `disableFeature` let a caller act on a disable that was only proposed.
**Cost if wrong.** `controls` and `features` disagree: a hook relaxes a freeze or pause the governance record still holds.
**Source.** `superpowers/specs/2026-11-05-regulated-kinds.md` §13 RK-3, §2.2.
