### CTR-ZTH-0046 — Prover views in a stateless ZetherStatements
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0046 · superseded-by: —

**Why.** The prover-only views (`transferStatement*`, `unshieldStatement`) read the token's `accountState` and move to one stateless contract, pairing with `ZetherDisclosure`; it takes the views out of a token that is over EIP-170.
**Cost if wrong.** The views stay in the token and its size budget (CTR-TOK-0024) is spent on code no transaction runs.
**Source.** `history/specs/2026-10-08-token-tree-design.md` T14, §6.1.
Change (2026-11-30, the Zether anonymity design, overview §2; status: BUILT on branch `zether-pool-l2`, the pool's L2 plan Tasks 2 and 18, UNAUDITED): `ZetherStatements` also serves `poolDepositStatement`, the pool deposit's transfer statement (the pool `opTag`, the receiver key `H_pool`, the binding `D`, no decoy floor). Source: the Zether anonymity design's overview §2 ([spec](../superpowers/specs/2026-11-30-zether-anonymity.md)) and its L2 plan (`superpowers/plans/2026-12-05-zether-anonymity-l2.md`).
