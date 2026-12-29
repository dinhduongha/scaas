### CTR-ZTH-0002 — Classical Zether gated to dev chains 31337/1337
- old: RS2-1 · status: superseded · owner: no · date: 2026-10-07 · normative: — · superseded-by: CTR-ZTH-0052

**What it said.** Classical Zether was gated by a hard-coded dev-chain allowlist (`ZetherSafety.isDevChain()`: chain ids 31337 / 1337) in the token's `initialize`, the proof verifier constructors and the registry's Zether Schnorr verifier; adding a chain was a code change and a new deployment.

**Why.** A hard-coded dev-chain allowlist in every constructor keeps unaudited Zether off real networks even with a manual deploy.
**Cost if wrong.** A configurable gate is one transaction away from production use.
**Source.** `history/specs/2026-10-03-zether-design.md:583`

Change (2026-10-20): owner 2026-10-20 (plan 5g-Z2) — the factory's Zether flag `zetherEnabled` (settable only on a dev
chain) is replaced by the generic kind gate `setKindEnabled` (kinds 2–3 start disabled); the dev-chain allowlist itself is
unchanged and now enforced, for the factory path, in the token's `initialize` and the verifier constructors (a factory
on a non-dev chain can enable the kind, but every creation reverts). Status: built on branch `rev2-zether-z2`, commit `0f88e66f` (plan Task 5g-Z2).

Change (2026-10-31): owner ruling 2026-10-31 — classical Zether is open on every chain like PQZ (testnet 7622 and mainnet 22776); the dev-chain allowlist is removed; the factory kind gate `setKindEnabled` stays. `ZetherSafety` (`isDevChain`, `requireDevChain`, error `ZetherNotDevChain`) leaves `src/` for `smartcontracts/evm/legacy/zether-ungate/` with the revert tests it had; the verifiers, `ZetherLib.init`, `ZetherSchnorrBls12381Verifier` and `DeployBase` (`DEPLOY_ZETHER`, the `zether-bls12381` UA kind) run no chain-id check; the only chain requirement is the BLS12-381 precompiles `0x0b`–`0x10`, and `DEPLOY_ZETHER` still refuses Hedera. Superseded by CTR-ZTH-0052. Status: done on branch `zether-ungate`.
