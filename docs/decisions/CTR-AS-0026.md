### CTR-AS-0026 — The pause-open set: unwrap x2, unwrapToUA and burn at fee mode NONE, on every path
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: contracts/asset-suite.md#CTR-AS-0026 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T28 `3a0c99fb` (`RegulatedBase`, by the inner selector), T30, T31 (no confidential selector); UNAUDITED. Tests `test/as/Pause.t.sol`, `confidential/ZetherPause.t.sol`, `PqzPause.t.sol`.
**Why.** Codex 5, Fable F-27: the draft named the outer entries and missed `burn`; owner 2026-11-05: a percent fee that computes to zero stays paused.
**Cost if wrong.** A pause stops the exits it promises to keep open, or lets a fee-bearing op through.
**Source.** `superpowers/specs/2026-11-05-regulated-kinds.md` §13 RK-7, §3.2, the owner's five calls 3.
