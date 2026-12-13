### CTR-ACC-0011 — The multi-key contract account is SmartKeyAccount in every chain family
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/accounts.md#CTR-ACC-0011 · superseded-by: —

**Why.** "Smart" marks a contract account and "key" its many keys; the old name said nothing a reader could use. One name in every family (EVM `SmartKeyAccount` and `SmartKeyAccountFactory`, the Solana, Sui, Aptos and Soroban equivalents) is renamed in code in phase P4, all at once.
**Cost if wrong.** Two names live side by side in code and docs for longer than P4; a half-renamed family reads as a different contract.
**Source.** `history/specs/2026-10-08-token-tree-design.md` T15.
