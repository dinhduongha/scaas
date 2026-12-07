### CTR-AS-0029 — Hook arguments are raw
- old: — · status: current · owner: no · date: 2026-11-05 · normative: contracts/asset-suite.md#CTR-AS-0029 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T26 `f55f43c0` (the "+0" pins in slots and gas, `test/governance/PlusZero.t.sol`), T30 `da66a98b` (`_regZetherSender`); UNAUDITED.
**Why.** Fable F-10: `ZetherLib.uaOf` hashes 128 calldata bytes; computed at the call site it would cost every plain kind.
**Cost if wrong.** The plain kinds pay for a control they do not have (CTR-GOV-0011 broken).
**Source.** `superpowers/specs/2026-11-05-regulated-kinds.md` §13 RK-10, §2.2.
