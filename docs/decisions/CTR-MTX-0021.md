### CTR-MTX-0021 — mtx names for every signature-authorized entry point
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/metatx.md#CTR-MTX-0021 · superseded-by: —

**Why.** Every external function whose authority comes from a subject's signature starts with `mtx` (tokens, `ZetherToken` rollover, `MandateWallet`, `SmartKeyAccount`, `SCaaSDex`), so readers and the node's call table tell signed paths from direct ones at a glance; `executeMetaTransaction` stays as the alias; EIP-712 type names and non-EVM op names are unchanged.
**Cost if wrong.** Mixed names hide which entry points need a signature and which only a caller.
**Source.** `history/specs/2026-10-07-metatx-generic.md` §2 A3, §3 MG-3.
Change (2026-10-08): entry table: every contract on `MetaTxBase` has `mtxExecute`/`mtxBatch`/`cancelNonce`; tokens add `mtxExecuteTransfer`, `mtxBatchTransfer`; `MandateWallet` and `SmartKeyAccount` named entries build a `MetaTransaction`. The non-EVM line is unchanged here. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §2 G4, §3 GC-5, GC-6.
Change (2026-10-08): the non-EVM exception is gone — non-EVM families name signed entries `mtx` in their own case (NET-ALL-0028). Source add: `history/specs/2026-10-08-nonevm-metacall-design.md` §6 Q1.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R25; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): the entry table is one `mtx*` form per operation on tokens and the router, with `mtxCancelNonce(UAEnvelope, uint256 lane, UASig)` there (Q2); the address forms only on `SmartKeyAccount`; the merged forms on the mandate wallets; `executeMetaTransaction` per R3.
