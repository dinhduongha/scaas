### CTR-ZTH-0046 — Prover views in a stateless ZetherStatements
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0046 · superseded-by: —

**Why.** The prover-only views (`transferStatement*`, `unshieldStatement`) read the token's `accountState` and move to one stateless contract, pairing with `ZetherDisclosure`; it takes the views out of a token that is over EIP-170.
**Cost if wrong.** The views stay in the token and its size budget (CTR-TOK-0024) is spent on code no transaction runs.
**Source.** `history/specs/2026-10-08-token-tree-design.md` T14, §6.1.
