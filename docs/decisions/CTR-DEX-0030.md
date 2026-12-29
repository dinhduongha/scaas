### CTR-DEX-0030 — Liquidity: one signed LiquidityOrder through the DEX, outcomes only
- old: — · status: current · owner: yes · date: 2026-11-10 · normative: contracts/dex.md#CTR-DEX-0030 · superseded-by: —

**Why.** A SCaaS token refuses `approve` from an EOA or a UA (CTR-TOK-0001, CTR-UA-0027), so no AMM router can pull a deposit.
Owner rulings 2026-11-10 (the liquidity spec §2): reuse the DEX's machinery, no adapter per AMM (R1); a signed typed
`LiquidityOrder` in the DEX's domain, the UA form (R2); SCaaS inputs pulled by the token's new DEX-only `mtxLiquidityPull`
in module T of every kind, a new token release (R3, R9, Q2 = yes), outside inputs and positions by the `DexPuller`; outcome
checks only (R4); withdraw as an order that gives the LP or the position (R5); the body in a new DEX module (R6); module
names by domain, `SCaaSDexLiquidityModule` and `SCaaSDexD` renamed `SCaaSDexGovernanceModule` (R7); no `mtxLiquidityVia`
yet (R10, Q3 = not now). Controller choices the owner may override: C1 the DEX's domain, every verifier recomputes `h`; C2
the UA purpose `trade`; C3 the minimum net of the fee, measured at the DEX and again at the recipient; C4 the fee on ERC-20
outputs only; C5 cancel by lane and expiry only; C6 kinds from the DEX's record; C7 the puller pulls a position by its
unchanged `pull`; C8 the rule ids; C9 at most eight inputs, outputs and extra tokens; C10 no `RelayFeeRouter` wrap in this
round (relayed directly at its signed relayer / fee, fee 0 included). Fable's review (approve with fixes) and re-check
(approve) are applied (spec §19, §19.1). Build choice (ua-mtx-liquidity): a token without code at the snapshot holds 0
(the plan's own interaction creates a v2 pair).
**Cost if wrong.** A new token release and DEX release; nothing deployed is upgraded, all chains test-only.
**Source.** `docs/superpowers/specs/2026-11-10-dex-liquidity.md`. Owner 2026-11-12 on deprecation (the Change of 2026-11-12 below): on the point after fix2 (D P3-4) that the DEX checks the signature itself if a SCaaS token's release is deprecated: this has nothing to do with deprecated or not; do not pull it into the DEX.
Change (2026-11-10): **built** on branch `ua-mtx-liquidity` (UNAUDITED): `SCaaSDexLiquidityModule`, `SCaaSDexCore`,
`LiquidityLib`, `mtxLiquidityPull` on the twelve kinds, `test/liquidity/`, `liquidity_kat.json`, `clientkeys`, the node row.
Change (2026-11-10, owner): the size stop of spec §9.3 (`SCaaSDex` 33,628 B, over its 33,594 B margin by 34 B) is resolved by
lever (a) (the liquidity views already in the module: 0 B) then lever (b): `mtxCancelOrders`, `mtxInvalidateNonces` and their
digest views move into the liquidity module behind typed stubs. Measured: `SCaaSDex` 32,809 B, the module 19,055 B, module T
17,418-20,219 B per kind, module A +27 B, the faces +154-181 B; `size-baseline.json` moved in its own commit. Status: done.
Change (2026-11-11, Fable review D P3-4 and D P3-5; both fixed by the Changes of 2026-11-12 below; controller call under the owner's leave: both limits are accepted and documented, no code change): the token kind is the `setMarket` snapshot, so a deprecated release's token stays SCaaS (its `mtxLiquidityPull` trusted, the DEX's own verify skipped) until `setMarket` again: the operator re-lists after every `deprecateToken`; and a stray balance at the DEX is anyone's on the liquidity path as on the exchange path (the sweep rule of CTR-DEX-0020). Both in [dex.md](../contracts/dex.md#CTR-DEX-0030).
Change (2026-11-12, owner: fix the documented limits now, Fable review D P3-4; status: superseded the same day by the next Change (owner: deprecation is not the DEX's), code and test in `smartcontracts/evm/legacy/ua-mtx-fix2-dex/`; was BUILT on branch `ua-mtx-fix2-contracts`, UNAUDITED): the liquidity path decides the skip of the DEX's own verify at use: a SCaaS input whose release the factory reports deprecated now (`versionOf`, `isTokenDeprecated`) is verified by the DEX itself as an outside input is (a derived signer is then refused, `BadSignature(h)`); the kind stays the `setMarket` snapshot and no re-listing follows a `deprecateToken`. Normative: [dex.md CTR-DEX-0030](../contracts/dex.md#CTR-DEX-0030).
Change (2026-11-12, owner; supersedes the previous Change; status: BUILT on branch `ua-mtx-fix2-dex`, UNAUDITED): **the DEX never reads a release's deprecation.** A SCaaS token's leg is trusted to the token's own verify (`mtxTrade`, `mtxLiquidityPull` verify `h` themselves), deprecated or not; deprecation is the factory's concern. Removed: the liquidity path's live read (`_deprecatedNow`, `versionOf` / `isTokenDeprecated`), the DEX's own verify it triggered and the derived-signer refusal tied to it; the DEX verifies `h` itself only for an outside input or a given position, as before D P3-4. The same holds on settle, exchange and hybrid ([CTR-DEX-0018](CTR-DEX-0018.md)), which closes Fable recheck2 P3-2 by this ruling. Backup: `smartcontracts/evm/legacy/ua-mtx-fix2-dex/` (the module and DEX before, the test `test_deprecatedRelease_dexVerifiesItself`, the mutant specs `mutants-d-p3-4*.json`). Test `test_deprecatedRelease_tokenStillVerifies` (a bad signature fails at the token, the good one settles, after the deprecation). Source: owner 2026-11-12, quoted under **Source.** above.
