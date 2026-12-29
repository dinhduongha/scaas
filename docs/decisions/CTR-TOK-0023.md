### CTR-TOK-0023 — Hedera is IS_HEDERA, not a child contract
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/token-wrappers.md#CTR-TOK-0023 · superseded-by: —

**Why.** Hedera is a per-chain variant, so each implementation carries an immutable `IS_HEDERA`; when set the signature check takes the HIP-632 path and `WrappedLib` associates HTS underlyings fail-closed (`HederaLib`). The three Hedera children and four copies of the override go for about 0.5–1 KB per implementation.
**Cost if wrong.** Hedera children triple the deployable set and keep four copies of one override in sync by hand.
**Source.** `history/specs/2026-10-08-token-tree-design.md` §2 (T3, T13), §3.
