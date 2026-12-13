### CTR-AS-0028 — A registry call is a bounded STATICCALL; failure reverts by name; the registry is pinned by codehash
- old: — · status: current · owner: no · date: 2026-11-05 · normative: contracts/asset-suite.md#CTR-AS-0028 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T29 `7411a468`; UNAUDITED. Tests `test/as/RegistryFailure.t.sol`, `RegulatedInit.t.sol`.
**Why.** Fable F-11, Codex 4: a Solidity view call forwards all gas and decodes any output; a registry checked for code only can be any code.
**Cost if wrong.** A hostile or failing registry starves a settlement, or a failure reads as eligible.
**Source.** `superpowers/specs/2026-11-05-regulated-kinds.md` §13 RK-9, §5.
