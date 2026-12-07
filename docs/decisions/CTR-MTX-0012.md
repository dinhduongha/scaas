### CTR-MTX-0012 — Gasless unwrap is mtxExecute(unwrap) with minOut
- old: R148(contract) · status: current · owner: yes · date: 2026-10-08 · normative: contracts/metatx.md#CTR-MTX-0012 · superseded-by: —

**Why.** A gasless unwrap lets holders exit without native gas; it is now `mtxExecute` with the wrapper's real `unwrap` calldata (fee class `AMOUNT`, fee after the call), and `minOut` still protects against rate moves between signing and execution.
**Cost if wrong.** Without `minOut` a relayer could time execution against the holder; a pseudo-op duplicates the direct function's checks.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:172`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-2, §7.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R23; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): `mtxUnwrap(UAEnvelope, uint256 wrapped, address recipient, uint256 minOut, UASig)` and `mtxUnwrapLeg(UAEnvelope, address underlying, …, UASig)` take today's `uaUnwrap` form, for native and derived ids.
