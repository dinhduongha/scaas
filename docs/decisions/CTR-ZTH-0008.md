### CTR-ZTH-0008 — ZetherToken on the one meta-tx base
- old: RS2-7, UD:§10 · status: current · owner: yes · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0008 · superseded-by: —

**Why.** Zether is a child of the meta-transaction layer, so every confidential token is gasless; with one base the separate `ZetherMetaTx` mixin goes and Zether is a `ZetherLayer` on `MetaTokenBase` (kinds `NORMAL_ZETHER`, `WRAPPED_ZETHER`, CTR-TOK-0021), using the base's nonce, envelope, fee and ticket; its entry points are allowlisted self-calls of `mtxExecute` (CTR-ZTH-0034). An early code draft declared `ISecureERC20 is IERC20`, which would have left confidential tokens without meta-transactions. Rejected: the early `IZetherToken` interface sketch (`schnorrAddress`, `zetherNonce`, `EncryptedBalance` structs, `transferConfidential` with a `metaTx.amount = 0` wrapper).
**Cost if wrong.** A second pipeline for Zether duplicates replay protection and fee logic.
**Source.** `history/specs/2026-10-03-zether-design.md:595`, `research/_USER-DECISIONS.md:331`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-9.
