### CTR-AS-0027 — P and F(from) of a meta-tx op run before the pipeline's checks; mtxCancelNonce is a meta-tx op
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: contracts/asset-suite.md#CTR-AS-0027 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T26 `f55f43c0` (`_regPre` at every seat), T28 `3a0c99fb`; UNAUDITED. Tests `test/as/Freeze.t.sol`, `FeeLegs.t.sol`.
**Why.** Fable F-09: authorization and the nonce run inside `MtxPipelineLib.pre*`, so a frozen `from` would cost the relayer a full verify; Codex 7 and owner 2026-11-05: no exception for `mtxCancelNonce`.
**Cost if wrong.** A frozen account burns relayer gas with PQ verifies that can never land, or cancels its own nonces while frozen.
**Source.** `superpowers/specs/2026-11-05-regulated-kinds.md` §13 RK-8, §2.2, the owner's five calls 4.
